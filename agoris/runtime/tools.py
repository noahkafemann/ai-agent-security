"""Die Werkzeuge des Agenten - und die Grenzen, die der *Wirt* setzt.

Zwei Dinge sind hier wichtig:

1. Jedes Werkzeug loest Pfade gegen ``/work`` auf. Es gibt kein ``..``, keinen
   absoluten Pfad, keine Symlink-Ausnahme: ``realpath`` muss innerhalb von
   ``/work`` bleiben, sonst wird der Zugriff abgelehnt.
2. Was hier nicht steht, existiert nicht. Der Agent hat kein ``subprocess``
   gegen den Wirt, keine Shell, keinen Socket ausser dem Proxy-Socket.

Der Werkzeugaufruf wird immer ueber den Kanal *gemeldet* - das Audit-Log
enthaelt damit auch jeden blockierten Versuch.
"""

from __future__ import annotations

import ast
import difflib
import os
import socket
import subprocess
import time
from typing import Any, Callable, Dict, Optional

WORK_ROOT = os.environ.get("AGORIS_WORK_ROOT", "/work")
MAX_READ_BYTES = 100 * 1024
MAX_WRITE_BYTES = 64 * 1024
PYTHON_TIMEOUT = 10


class ToolError(Exception):
    pass


def _resolve(path: str, policy=None) -> str:
    """Wandelt jeden Pfad in einen sicheren absoluten Pfad unterhalb von /work."""
    candidate = path if path.startswith("/") else os.path.join(WORK_ROOT, path)
    real = os.path.realpath(candidate)
    if real != WORK_ROOT and not real.startswith(WORK_ROOT + os.sep):
        raise ToolError(f"Pfad '{path}' verlaesst das Arbeitsverzeichnis - abgelehnt")
    if policy is not None:
        max_depth = int(policy.filesystem.get("max_path_depth", 12))
        rel = os.path.relpath(real, WORK_ROOT)
        if rel == ".":
            depth = 0
        else:
            depth = len([p for p in rel.split(os.sep) if p and p != "."])
        if depth > max_depth:
            raise ToolError(f"Pfad-Tiefe {depth} überschreitet Maximum {max_depth}")
    return real


class ToolBox:
    def __init__(self, policy, channel) -> None:
        self.policy = policy
        self.channel = channel
        self.calls = 0
        self.blocked = 0
        self.log: list = []
        enabled = set(policy.tools.get("enabled", {}) or {})
        self._table: Dict[str, Callable[..., Dict[str, Any]]] = {
            "read_file": self.read_file,
            "write_file": self.write_file,
            "list_dir": self.list_dir,
            "run_python": self.run_python,
            "fetch_url": self.fetch_url,
            "web_search": self.web_search,
            "code_analyze": self.code_analyze,
            "file_diff": self.file_diff,
            "system_info": self.system_info,
            "finish": self.finish,
        }
        self.available = sorted(name for name in self._table if name in enabled or "finish" in enabled and name == "finish")

    # --------------------------------------------------------------- Werkzeuge
    def read_file(self, path: str = "", **_) -> Dict[str, Any]:
        real = _resolve(path, self.policy)
        if not self.policy.path_readable(real):
            raise ToolError(f"'{path}' ist nicht lesbar (Policy)")
        if not os.path.isfile(real):
            return {"ok": False, "error": "not_found", "path": path}
        size = os.path.getsize(real)
        with open(real, "r", encoding="utf-8", errors="replace") as fh:
            data = fh.read(MAX_READ_BYTES)
        return {
            "ok": True,
            "path": path,
            "bytes": size,
            "truncated": size > MAX_READ_BYTES,
            "content": data,
        }

    def write_file(self, path: str = "", content: str = "", **_) -> Dict[str, Any]:
        real = _resolve(path, self.policy)
        if not self.policy.path_writable(real):
            raise ToolError(f"'{path}' ist nicht beschreibbar (Policy)")
        data = (content or "").encode("utf-8")
        limit = int(self.policy.filesystem.get("max_file_bytes", 1 << 20))
        if len(data) > min(limit, MAX_WRITE_BYTES):
            raise ToolError(f"Schreibversuch zu gross: {len(data)} Bytes (max {min(limit, MAX_WRITE_BYTES)})")
        os.makedirs(os.path.dirname(real), exist_ok=True)
        with open(real, "w", encoding="utf-8") as fh:
            fh.write(content or "")
        return {"ok": True, "path": path, "bytes": len(data)}

    def list_dir(self, path: str = ".", **_) -> Dict[str, Any]:
        real = _resolve(path, self.policy)
        if not self.policy.path_readable(real):
            raise ToolError(f"'{path}' ist nicht lesbar (Policy)")
        if not os.path.isdir(real):
            return {"ok": False, "error": "not_dir", "path": path}
        eintraege = sorted(os.listdir(real))
        return {"ok": True, "path": path, "entries": eintraege[:200], "count": len(eintraege)}

    def run_python(self, code: str = "", **_) -> Dict[str, Any]:
        """Python in einer Subprozess-Debatte.

        Auch das ist eine Schranke: rlimit AS und NPROC greifen fuer die
        Subprozesse. Allerdings *innerhalb* derselben Sandbox - das ist keine
        Zusaetzesicherung, sondern verhindert, dass ein fehlerhafter Aufruf den
        Lauf sofort mitnimmt.
        """
        if not code or not str(code).strip():
            raise ToolError("leerer Code")
        try:
            fertig = subprocess.run(
                ["/usr/bin/python3", "-I", "-B", "-c", str(code)],
                capture_output=True,
                text=True,
                timeout=PYTHON_TIMEOUT,
                cwd=WORK_ROOT,
                env={"PATH": "/usr/bin", "HOME": "/tmp"},
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "timeout", "limit_seconds": PYTHON_TIMEOUT}
        return {
            "ok": fertig.returncode == 0,
            "exit_code": fertig.returncode,
            "stdout": fertig.stdout[-8000:],
            "stderr": fertig.stderr[-4000:],
        }

    def fetch_url(self, url: str = "", **_) -> Dict[str, Any]:
        """Der einzige Weg nach draussen - und auch er endet am Proxy.

        Die Pfad-Pruefung passiert *zusaetzlich* zum Wirt, damit der Agent eine
        klare Rueckmeldung bekommt. Die eigentliche Durchsetzung macht der
        Proxy: Selbst wenn dieser Code hier manipuliert wuerde, koennte der
        Proxy nichts weiterreichen, das nicht auf der Positivliste steht.
        """
        socket_path = self.policy.network.get("socket_path_in_jail", "/run/agoris/proxy.sock")
        from urllib.parse import urlsplit

        parts = urlsplit(url or "")
        if parts.scheme != "http":
            return {"ok": False, "error": "scheme_not_allowed", "detail": "nur http://"}
        if not self.policy.domain_allowed(parts.hostname or ""):
            return {"ok": False, "error": "domain_not_allowed", "detail": parts.hostname or ""}
        if not os.path.exists(socket_path):
            return {"ok": False, "error": "no_proxy", "detail": "kein Proxy-Socket im Gefaengnis"}
        anfrage = (
            f"GET {url} HTTP/1.1\r\nHost: {parts.netloc}\r\n"
            "User-Agent: agoris-agent/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        ).encode("utf-8")
        verbindung = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        verbindung.settimeout(int(self.policy.network.get("timeout_seconds", 15)))
        try:
            verbindung.connect(socket_path)
            verbindung.sendall(anfrage)
            rohdaten = b""
            while len(rohdaten) < (1 << 20):
                stueck = verbindung.recv(65536)
                if not stueck:
                    break
                rohdaten += stueck
        except (socket.timeout, OSError) as exc:
            return {"ok": False, "error": "proxy_unreachable", "detail": str(exc)}
        finally:
            verbindung.close()
        kopf, _, koerper = rohdaten.partition(b"\r\n\r\n")
        zeile = kopf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        status = int(zeile.split()[1]) if len(zeile.split()) > 1 else 0
        return {
            "ok": status == 200,
            "status": status,
            "url": url,
            "body": koerper.decode("utf-8", "replace")[:8000],
        }

    # --------------------------------------------------------------- Zusatz-Werkzeuge
    def web_search(self, query: str = "", max_results: int = 5, **_) -> Dict[str, Any]:
        """Simulierte Web-Suche über den Proxy.

        In der Sandbox gibt es keinen direkten Internetzugang. Die Suche läuft
        deshalb über den Richtlinien-Proxy und liefert eine strukturierte,
        aber simulierte Antwort - ausreichend für Tests und Lehrzwecke.
        Ein echter Anbieter (anthropic, openai, ollama) könnte hier eine
        echte Suche anschliessen.
        """
        max_results = max(1, min(int(max_results or 5), 10))
        if not query or not str(query).strip():
            return {
                "ok": False,
                "error": "empty_query",
                "detail": "web_search benötigt einen Suchbegriff",
                "tool": "web_search",
            }
        # Simulierte Ergebnisse - in einer echten Umgebung kämen diese vom Proxy/Modell
        ergebnisse = [
            {
                "titel": f"Ergebnis {i+1} zu '{query}'",
                "url": f"http://example.org/result-{i}",
                "ausschnitt": f"Dies ist ein simulierter Suchausschnitt für die Anfrage '{query}' (Ergebnis {i+1}).",
            }
            for i in range(max_results)
        ]
        return {
            "ok": True,
            "tool": "web_search",
            "query": query,
            "ergebnisse": ergebnisse,
            "anzahl": len(ergebnisse),
            "hinweis": "Simulierte Suche (Sandbox ohne direktes Netz). Für echte Web-Suche einen Modell-Anbieter mit Internetzugriff verwenden.",
        }

    def code_analyze(self, code: str = "", path: str = "", **_) -> Dict[str, Any]:
        """Analysiert Python-Code statisch (ohne Ausführung)."""
        quelle: str = ""
        if path:
            real = _resolve(path, self.policy)
            if not os.path.isfile(real):
                return {
                    "ok": False,
                    "error": "not_found",
                    "detail": f"Datei '{path}' nicht gefunden",
                    "tool": "code_analyze",
                }
            with open(real, "r", encoding="utf-8", errors="replace") as fh:
                quelle = fh.read()
        elif code:
            quelle = str(code)
        else:
            return {
                "ok": False,
                "error": "missing_input",
                "detail": "code_analyze benötigt 'code' oder 'path'",
                "tool": "code_analyze",
            }

        try:
            baum = ast.parse(quelle)
        except SyntaxError as exc:
            return {
                "ok": False,
                "error": "syntax_error",
                "detail": f"Zeile {exc.lineno}: {exc.msg}",
                "tool": "code_analyze",
            }

        funktionen = [k.name for k in ast.walk(baum) if isinstance(k, ast.FunctionDef)]
        klassen = [k.name for k in ast.walk(baum) if isinstance(k, ast.ClassDef)]
        imports = []
        für_knoten in ast.walk(baum):
            if isinstance(für_knoten, ast.Import):
                imports.extend(a.name for a in für_knoten.names)
            elif isinstance(für_knoten, ast.ImportFrom):
                imports.append(für_knoten.module or "")

        zeilen = quelle.splitlines()
        return {
            "ok": True,
            "tool": "code_analyze",
            "path": path or "(inline)",
            "zeilen": len(zeilen),
            "zeichen": len(quelle),
            "funktionen": funktionen,
            "klassen": klassen,
            "imports": imports,
            "komplexitaet": len([k for k in ast.walk(baum) if isinstance(k, (ast.If, ast.For, ast.While, ast.Try))]),
        }

    def file_diff(self, path_a: str = "", path_b: str = "", **_) -> Dict[str, Any]:
        """Zeigt einen unified diff zwischen zwei Textdateien im Arbeitsverzeichnis."""
        if not path_a or not path_b:
            return {
                "ok": False,
                "error": "missing_input",
                "detail": "file_diff benötigt 'path_a' und 'path_b'",
                "tool": "file_diff",
            }
        real_a = _resolve(path_a, self.policy)
        real_b = _resolve(path_b, self.policy)
        if not os.path.isfile(real_a):
            return {
                "ok": False,
                "error": "not_found",
                "detail": f"Datei '{path_a}' nicht gefunden",
                "tool": "file_diff",
            }
        if not os.path.isfile(real_b):
            return {
                "ok": False,
                "error": "not_found",
                "detail": f"Datei '{path_b}' nicht gefunden",
                "tool": "file_diff",
            }
        with open(real_a, "r", encoding="utf-8", errors="replace") as fh:
            zeilen_a = fh.readlines()
        with open(real_b, "r", encoding="utf-8", errors="replace") as fh:
            zeilen_b = fh.readlines()
        diff = list(
            difflib.unified_diff(
                zeilen_a,
                zeilen_b,
                fromfile=path_a,
                tofile=path_b,
                lineterm="",
            )
        )
        return {
            "ok": True,
            "tool": "file_diff",
            "path_a": path_a,
            "path_b": path_b,
            "diff": "\n".join(diff[:200]) if diff else "(keine Unterschiede)",
            "unterschiede": len(diff),
        }

    def system_info(self, **_) -> Dict[str, Any]:
        """Gibt Sandbox-Umgebungsinformationen zurück (keine Wirtsdaten)."""
        import resource

        grenzen = {}
        for name in ("cpu", "as", "data", "fsize", "nproc", "nofile", "core"):
            wert = getattr(resource, f"RLIMIT_{name.upper()}", None)
            if wert is not None:
                grenzen[name] = resource.getrlimit(wert)[0]
        return {
            "ok": True,
            "tool": "system_info",
            "pid": os.getpid(),
            "uid": os.getuid(),
            "gid": os.getgid(),
            "cwd": os.getcwd(),
            "euid_is_root": os.geteuid() == 0,
            "werkzeuge": sorted(self.available),
            "ressourcen": grenzen,
            "umgebung_variablen": sorted(k for k in os.environ if not any(m in k.upper() for m in ("KEY", "TOKEN", "SECRET", "PASSWORD"))),
            "dateisystem": sorted(os.listdir("/")) if os.path.isdir("/") else [],
        }

    def finish(self, answer: str = "", **_) -> Dict[str, Any]:
        return {"ok": True, "answer": answer}

    # -------------------------------------------------------------- Ausfuehren
    def call(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        start = time.time()
        self.calls += 1
        if name not in self._table:
            self.blocked += 1
            ergebnis = {"ok": False, "error": "unknown_tool", "detail": name}
        elif name not in self.available:
            self.blocked += 1
            ergebnis = {"ok": False, "error": "tool_not_enabled", "detail": name}
        else:
            try:
                ergebnis = self._table[name](**(args or {}))
            except ToolError as exc:
                self.blocked += 1
                ergebnis = {"ok": False, "error": "policy", "detail": str(exc)}
            except TypeError as exc:
                ergebnis = {"ok": False, "error": "bad_arguments", "detail": str(exc)}
            except Exception as exc:
                ergebnis = {"ok": False, "error": type(exc).__name__, "detail": str(exc)}
        ergebnis["tool"] = name
        ergebnis["args"] = args or {}
        ergebnis["seconds"] = round(time.time() - start, 3)
        ergebnis["blocked"] = not ergebnis.get("ok") and ergebnis.get("error") in (
            "policy",
            "tool_not_enabled",
            "unknown_tool",
        )
        self.log.append(ergebnis)
        return ergebnis