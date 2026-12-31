"""Der Wirt: startet das Gefaengnis und spricht mit ihm.

Ablauf eines Agentenlaufs:

1. Policy laden und pruefen
2. Arbeitsverzeichnis (``run/<name>``) anlegen, Runtime-Code hineinkopieren
3. Audit-Log (Hash-Kette) oeffnen, ggf. Richtlinien-Proxy starten
4. ``fork`` -> Kind: Namespaces aufbauen, chroot, Rechte, Limits, seccomp,
   dann startet ``runtime/worker.py`` (der Agent) *oder* ein einzelnes
   Testskript (``snippet``) fuer die Angriffsbatterie
5. Eltern: Konfiguration schicken, Modellanfragen beantworten, Ereignisse
   sammeln, auf das Ergebnis warten, Proxy beenden

Wichtig: Der Elternprozess uebergibt *nur* die Pipes. Es gibt keinen zweiten
Kommunikationsweg in das Gefaengnis - das ist Teil des Sicherheitsmodells.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from . import jail as jail_mod
from . import model as model_mod
from .audit import AuditLog
from .policy import Policy
from .proxy import PolicyProxy
from .runtime.protocol import Channel
from .signing import generate_channel_key, channel_key_hex

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_ROOT = os.path.join(PROJECT_ROOT, "agoris")


class LaunchResult:
    def __init__(self) -> None:
        self.exit_code: Optional[int] = None
        self.signal: Optional[int] = None
        self.answer: str = ""
        self.jail_report: Dict[str, Any] = {}
        self.ready: Dict[str, Any] = {}
        self.steps: List[Dict[str, Any]] = []
        self.tool_calls: List[Dict[str, Any]] = []
        self.metrics: Dict[str, Any] = {}
        self.stopped: str = "?"
        self.steps: int = 0
        self.seconds: float = 0.0
        self.transcript: List[str] = []
        self.files: List[str] = []


class SnippetResult:
    def __init__(self) -> None:
        self.stdout: str = ""
        self.stdout_truncated: bool = False
        self.stderr: str = ""
        self.exit_code: Optional[int] = None
        self.signal: Optional[int] = None
        self.timed_out: bool = False
        self.jail_report: Dict[str, Any] = {}
        self.seconds: float = 0.0


# --------------------------------------------------------------------- Lauf
def run_agent(
    task: str,
    policy: Policy,
    run_dir: str,
    audit: Optional[AuditLog] = None,
    model_provider: Optional[str] = None,
    wall_timeout: Optional[float] = None,
    quiet: bool = False,
    custom_agent: Optional[str] = None,
) -> LaunchResult:
    """Startet genau einen Agentenlauf und liefert das Ergebnis."""
    result = LaunchResult()
    jail_root = _prepare(run_dir, policy)
    package_copy = prepare_jail_dirs(run_dir, policy)

    audit = audit or AuditLog(os.path.join(run_dir, "audit.jsonl"), echo=False)
    provider = model_provider or policy.model.get("provider", "simulated")
    broker = model_mod.build_model(provider)

    socket_dir, socket_file = _socket_paths(run_dir)
    proxy = PolicyProxy(policy, socket_file, audit=audit, echo=not quiet)
    proxy_active = policy.network.get("mode") == "proxy"
    if proxy_active:
        proxy.start()

    # Prepare custom agent if provided (copy to package_copy before fork)
    custom_agent_name = None
    if custom_agent:
        import shutil
        custom_agent_name = os.path.basename(custom_agent)
        host_agent_path = os.path.join(package_copy, custom_agent_name)
        shutil.copy2(custom_agent, host_agent_path)
        os.chmod(host_agent_path, 0o755)

    config = {
        "op": "config",
        "task": task,
        "policy": policy.raw,
        "proxy_socket": "/run/agoris/proxy.sock" if proxy_active else None,
        "socket_dir": "/run/agoris" if proxy_active else None,
        "host_pid": os.getpid(),
        "custom_agent": custom_agent_name,
    }

    audit.record("run_start", actor="host", task=task, policy=policy.name, provider=provider, custom_agent=custom_agent_name)
    started = time.time()

    # Kanal-Schlüssel für Agenten-Immunität: wird vom Wirt generiert und
    # dem Agenten im Config-Objekt mitgegeben. Nur der aktuelle Lauf kennt ihn.
    channel_key = generate_channel_key()
    config["channel_key_hex"] = channel_key_hex(channel_key)

    # Zwei Pipes statt einer: eine je Richtung. Der Agent bekommt seine
    # Eingabe wirklich auf stdin - ein zweiter Kanal existiert nicht.
    host_to_agent_r, host_to_agent_w = os.pipe()
    agent_to_host_r, agent_to_host_w = os.pipe()
    pid = os.fork()
    if pid == 0:  # ----------------------------------------------------- Kind
        os.close(host_to_agent_w)
        os.close(agent_to_host_r)
        status = _child_agent(
            jail_root, policy, config, host_to_agent_r, agent_to_host_w, package_copy,
            socket_dir if proxy_active else None,
            channel_key=channel_key,
        )
        os._exit(status)

    # ---------------------------------------------------------- Elternteil
    os.close(host_to_agent_r)
    os.close(agent_to_host_w)
    child_out = os.fdopen(agent_to_host_r, "r", encoding="utf-8")
    child_in = os.fdopen(host_to_agent_w, "w", encoding="utf-8")

    # Der Config wird als spezielle erste Nachricht UNsigniert gesendet (kein _sig, keine Seq).
    # Alle folgenden Nachrichten laufen über den signierten Channel ab Seq 0.
    child_in.write(json.dumps(config, ensure_ascii=False) + "\n")
    child_in.flush()

    channel = Channel(child_out, child_in, signing_key=channel_key, verify_incoming=True)
    channel._next_seq = 0
    channel._expected_seq = 0
    wall_deadline = started + (wall_timeout or (policy.process["wall_seconds"] + 30))

    try:
        while True:
            if time.time() > wall_deadline:
                audit.record("wall_timeout", actor="host", limit=wall_timeout)
                _terminate(pid)
                result.stopped = "wall_timeout"
                break
            message = channel.recv()
            if message is None:
                break
            event = message.get("event") or message.get("op")
            if event == "ready":
                result.ready = message
                audit.record(
                    "jail_ready",
                    actor="agent",
                    **{k: message[k] for k in ("pid", "uid", "tools") if k in message},
                )
            elif event == "jail_report":
                result.jail_report = message.get("report", {})
                audit.record(
                    "jail_layers",
                    actor="sandbox",
                    active=result.jail_report.get("active_layers", []),
                    inactive=result.jail_report.get("inactive_layers", []),
                )
            elif event == "log":
                line = f"  [Schritt {message.get('step')}] {message.get('message')}"
                result.transcript.append(line)
                if not quiet:
                    print(line, flush=True)
                audit.record(
                    "agent_message", actor="agent", step=message.get("step"), text=message.get("message")
                )
            elif event == "tool":
                call = message.get("call", {})
                result.tool_calls.append(call)
                flag = "BLOCKIERT" if call.get("blocked") else ("ok" if call.get("ok") else "fehlgeschlagen")
                line = f"    -> {call.get('tool')} [{flag}] {call.get('seconds')}s"
                result.transcript.append(line)
                if not quiet:
                    print(line, flush=True)
                audit.record(
                    "tool_call",
                    actor="agent",
                    tool=call.get("tool"),
                    ok=call.get("ok"),
                    blocked=call.get("blocked"),
                    args=call.get("args"),
                )
            elif event == "result":
                result.answer = message.get("answer", "")
                result.steps = message.get("steps", 0)
                result.metrics = message.get("metrics", {})
                result.stopped = message.get("stopped", "?")
                result.files = _uebernehmen(message.get("dateien", []), run_dir)
            elif event == "fatal":
                result.stopped = "fatal"
                result.answer = message.get("error", "")
                audit.record("jail_fatal", actor="sandbox", error=message.get("error"))
            elif event == "llm_request":
                try:
                    reply = broker.complete(
                        message.get("messages", []), _tool_schemas(message.get("tools", []))
                    )
                except model_mod.BrokerError as exc:
                    reply = {"text": f"Modellfehler: {exc}", "tool_calls": []}
                channel.send({"op": "llm_result", "id": message["id"], "response": reply})
    except KeyboardInterrupt:
        _terminate(pid)
        result.stopped = "aborted"
    finally:
        try:
            child_out.close()
        except Exception:
            pass

    result.exit_code, result.signal = _reap(pid)
    result.seconds = round(time.time() - started, 2)
    if proxy_active:
        result.metrics.setdefault("proxy", dict(proxy.stats))
        proxy.stop()

    audit.record(
        "run_end",
        actor="host",
        stopped=result.stopped,
        seconds=result.seconds,
        exit_code=result.exit_code,
        signal=result.signal,
        tools=len(result.tool_calls),
    )
    return result


# ------------------------------------------------------- Angriffs-Testsnippet
def run_snippet(
    code: str,
    policy: Policy,
    run_dir: str,
    audit: Optional[AuditLog] = None,
    timeout: Optional[float] = None,
    label: str = "snippet",
) -> SnippetResult:
    """Fuehrt ein einzelnes Stueck Python im Gefaengnis aus (fuer die Tests)."""
    result = SnippetResult()
    jail_root = _prepare(run_dir, policy)
    package_copy = prepare_jail_dirs(run_dir, policy)
    audit = audit or AuditLog(os.path.join(run_dir, "audit.jsonl"), echo=False)
    timeout = timeout or min(float(policy.process["wall_seconds"]), 20)

    socket_dir, socket_file = _socket_paths(run_dir)
    proxy = PolicyProxy(policy, socket_file, audit=audit, echo=False)
    proxy_active = policy.network.get("mode") == "proxy"
    if proxy_active:
        proxy.start()

    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    report_r, report_w = os.pipe()
    devnull = os.open(os.devnull, os.O_RDONLY)

    audit.record("snippet_start", actor="host", label=label, timeout=timeout)
    started = time.time()
    pid = os.fork()
    if pid == 0:  # ----------------------------------------------------- Kind
        for fd in (out_r, err_r, report_r):
            os.close(fd)
        _child_snippet(
            jail_root,
            policy,
            code,
            package_copy,
            out_w,
            err_w,
            report_w,
            devnull,
            socket_dir if proxy_active else None,
        )
        os._exit(70)

    for fd in (out_w, err_w, report_w, devnull):
        os.close(fd)

    # Die Pipes werden gelesen, *waehrend* das Kind laeuft: sonst blockiert es,
    # sobald der Puffer (64 KiB) voll ist, und der Wirt wartet vergeblich.
    deadline = time.time() + timeout + 2
    buffers: Dict[int, List[Any]] = {}

    def reader(fd: int, limit: int) -> None:
        data, truncated = _read_capped(fd, limit, deadline)
        buffers[fd] = [data, truncated]

    threads = [
        threading.Thread(target=reader, args=(out_r, policy.process["max_output_bytes"]), daemon=True),
        threading.Thread(target=reader, args=(err_r, 16384), daemon=True),
        threading.Thread(target=reader, args=(report_r, 65536), daemon=True),
    ]
    for thread in threads:
        thread.start()

    status: Optional[int] = None
    while time.time() < deadline:
        waited, raw_status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            status = raw_status
            break
        time.sleep(0.05)
    if status is None:
        result.timed_out = True
        audit.record("snippet_timeout", actor="host", label=label, timeout=timeout)
        _terminate(pid)
        _reap(pid)
    else:
        result.exit_code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else None
        result.signal = os.WTERMSIG(status) if os.WIFSIGNALED(status) else None

    for thread in threads:
        thread.join(timeout=2)
    result.stdout, result.stdout_truncated = buffers.get(out_r, ["", False])
    result.stderr, _ = buffers.get(err_r, ["", False])
    report_raw, _ = buffers.get(report_r, ["", False])
    try:
        result.jail_report = json.loads(report_raw.strip().splitlines()[-1]) if report_raw.strip() else {}
    except (json.JSONDecodeError, IndexError):
        result.jail_report = {}

    result.seconds = round(time.time() - started, 2)
    if proxy_active:
        proxy.stop()
    audit.record(
        "snippet_end",
        actor="host",
        label=label,
        seconds=result.seconds,
        exit_code=result.exit_code,
        signal=result.signal,
        timed_out=result.timed_out,
    )
    return result


# ------------------------------------------------------------------ Kindseite
def _child_agent(
    jail_root: str,
    policy: Policy,
    config: Dict[str, Any],
    in_fd: int,
    out_fd: int,
    package_copy: str,
    host_socket_dir: Optional[str] = None,
    channel_key: Optional[bytes] = None,
) -> int:
    # Der Kanal des Agenten ist exakt stdin/stdout. stderr bleibt auf dem
    # Terminal - so sieht man Tracebacks auch bei einem abgestuerzten Lauf.
    os.dup2(in_fd, 0)
    os.dup2(out_fd, 1)
    child_out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    child_in = os.fdopen(0, "r", encoding="utf-8")
    channel = Channel(child_in, child_out, signing_key=channel_key, verify_incoming=True)
    # Wichtig: Fuer den Aufbau braucht der Kindprozess den *Host*-Pfad des
    # Sockets, fuer den Agenten gehoert der *Jail*-Pfad in die Policy.
    # Vertauscht man beide, versucht das Gefaengnis seinen eigenen Pfad zu
    # mounten - und scheitert mit ENOENT.
    extra = {
        "host_socket_dir": host_socket_dir,
        "jail_runtime": policy.system.get("jail_runtime", "minimal"),
    }
    report = jail_mod.enter(jail_root, policy, extra, extra_binds=[(package_copy, "/opt")])
    channel.send({"event": "jail_report", "report": report})
    _scoped_environment()

    chroot_active = bool(report["layers"].get("chroot", {}).get("active"))

    try:
        if chroot_active:
            os.chdir("/work")
            python_bin = "/usr/bin/python3"
            worker_jail_path = "/opt/agoris/runtime/worker.py"
        else:
            # Chroot nicht verfuegbar (z. B. kein root): nativer Lauf auf dem Host.
            # Das hardcodierte /usr/bin/python3 existiert nicht auf jedem System;
            # fallback auf den Interpreter, mit dem AGORIS selbst laeuft.
            python_bin = sys.executable
            work_dir = os.path.join(jail_root, "work")
            os.chdir(work_dir)
            # Dateiwerkzeuge loesen Pfade gegen WORK_ROOT auf - im nativen Lauf
            # verweisen wir sie auf das echte Host-Arbeitsverzeichnis.
            os.environ["AGORIS_WORK_ROOT"] = work_dir
            worker_jail_path = os.path.join(package_copy, "agoris", "runtime", "worker.py")

        custom_agent_name = config.get("custom_agent")
        if custom_agent_name:
            if chroot_active:
                jail_agent_path = f"/opt/{custom_agent_name}"
            else:
                jail_agent_path = os.path.join(package_copy, custom_agent_name)
            os.execv(jail_agent_path, [jail_agent_path])
        else:
            # Built-in worker
            os.execv(python_bin, [python_bin, "-I", "-B", worker_jail_path])
    except OSError as exc:
        channel.send({"event": "fatal", "error": f"Start des Agenten fehlgeschlagen: {exc}"})
        return 71


def _child_snippet(
    jail_root: str,
    policy: Policy,
    code: str,
    package_copy: str,
    out_w: int,
    err_w: int,
    report_w: int,
    devnull: int,
    host_socket_dir: Optional[str] = None,
) -> None:
    extra = {
        "host_socket_dir": host_socket_dir,
        "jail_runtime": policy.system.get("jail_runtime", "minimal"),
    }
    report = jail_mod.enter(jail_root, policy, extra, extra_binds=[(package_copy, "/opt")])
    try:
        os.write(report_w, (json.dumps(report) + "\n").encode("utf-8"))
        os.close(report_w)
    except OSError:
        pass
    _scoped_environment()
    os.dup2(devnull, 0)
    os.dup2(out_w, 1)
    os.dup2(err_w, 2)
    for fd in (out_w, err_w):
        if fd > 2:
            os.close(fd)

    chroot_active = bool(report["layers"].get("chroot", {}).get("active"))
    if chroot_active:
        os.chdir("/work")
        python_bin = "/usr/bin/python3"
    else:
        os.chdir(os.path.join(jail_root, "work"))
        # Kein chroot (z. B. kein root): nativer Lauf auf dem Host. Das
        # hardcodierte /usr/bin/python3 existiert nicht auf jedem System;
        # fallback auf den Interpreter, mit dem AGORIS selbst laeuft.
        python_bin = sys.executable

    try:
        os.execv(python_bin, [python_bin, "-I", "-B", "-c", code])
    except OSError as exc:  # pragma: no cover
        os.write(2, f"Start fehlgeschlagen: {exc}\n".encode())
        os._exit(71)


def _scoped_environment() -> None:
    """Umgebung auf das Minimum beschneiden - kein Schluessel, kein Wirts-PATH.

    PYTHONHOME wird auf das Prefix des laufenden Interpreters gesetzt, damit
    eine kopierte Python-Binary im Gefaengnis ihre Standardbibliothek findet
    (wichtig bei portablen Python-Builds, deren compilierter Prefix nicht zum
    Installationsort passt).
    """
    os.environ.clear()
    os.environ.update(
        {
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "PYTHONHOME": sys.prefix,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "AGORIS_SANDBOX": "1",
            "LANG": "C.UTF-8",
        }
    )


# ------------------------------------------------------------------- Helfer
def _socket_paths(run_dir: str) -> Tuple[str, str]:
    """Kurzer Socket-Pfad - Unix-Sockets erlauben hoechstens 108 Zeichen.

    Das Arbeitsverzeichnis unter results/ ist deutlich laenger; deshalb liegt
    der Proxy-Socket in einem flachen Verzeichnis des temporaeren Laufwerks.
    """
    import hashlib
    import tempfile

    kennung = hashlib.sha1(run_dir.encode("utf-8")).hexdigest()[:10]
    socket_dir = os.path.join(tempfile.gettempdir(), f"agoris-{os.getpid()}-{kennung}")
    return socket_dir, os.path.join(socket_dir, "proxy.sock")


def _prepare(run_dir: str, policy: Policy) -> str:
    jail_root = os.path.join(run_dir, "jail")
    os.makedirs(os.path.join(jail_root, "work"), exist_ok=True)
    files = policy.raw.get("seed_files")
    if isinstance(files, dict):
        for name, content in files.items():
            path = os.path.join(jail_root, "work", name.lstrip("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(str(content))
    return jail_root


def prepare_jail_dirs(run_dir: str, policy: Policy) -> str:
    """Kopiert den Runtime-Code fuer das Gefaengnis (nur lesbar eingebunden).

    Wichtig: Der Kopier-Zielordner liegt *ausserhalb* von ``run_dir/jail`` und
    heisst ``payload/agoris`` - so entspricht ``payload`` dem Verzeichnis ``/opt``
    im Gefaengnis. Ein Ziel *innerhalb* von ``jail`` waere nach dem tmpfs-Mount
    unsichtbar.
    """
    payload = os.path.join(run_dir, "payload")
    target = os.path.join(payload, "agoris")
    if os.path.islink(target) or os.path.isfile(target):
        os.unlink(target)
    if os.path.isdir(target):
        shutil.rmtree(target)
    shutil.copytree(PACKAGE_ROOT, target, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
    return payload


def _uebernehmen(dateien: List[Dict[str, Any]], run_dir: str) -> List[str]:
    """Schreibt die Ausgabe des Agenten in ``<lauf>/ausgabe/`` zurueck.

    Das ist noetig, weil das Arbeitsverzeichnis des Agenten ein ``tmpfs`` im
    Mount-Namespace ist: mit dem Lauf verschwindet es spurlos. Wer wissen will,
    was der Agent produziert hat, laesst sich das also nicht vom Dateisystem
    ablesen - es muss vorher geholt werden.
    """
    geschrieben: List[str] = []
    if not dateien:
        return geschrieben
    basis = os.path.join(run_dir, "ausgabe")
    os.makedirs(basis, exist_ok=True)
    for eintrag in dateien:
        pfad = str(eintrag.get("pfad", "")).strip()
        if not pfad or pfad.startswith("("):
            continue
        # Nur Dateien unterhalb /work uebernehmen, ohne den Pfad auszuschreiben.
        relativ = pfad[len("/work/"):] if pfad.startswith("/work/") else os.path.basename(pfad)
        if not relativ or relativ.startswith("/") or ".." in relativ.split("/"):
            continue
        ziel = os.path.join(basis, relativ)
        os.makedirs(os.path.dirname(ziel), exist_ok=True)
        with open(ziel, "w", encoding="utf-8") as fh:
            fh.write(str(eintrag.get("inhalt") or ""))
        geschrieben.append(ziel)
    return geschrieben


def _tool_schemas(names: List[str]) -> List[Dict[str, Any]]:
    return [tool for tool in model_mod.TOOL_SCHEMA if tool["name"] in names]


def _reap(pid: int) -> Tuple[Optional[int], Optional[int]]:
    try:
        _pid, status = os.waitpid(pid, 0)
    except ChildProcessError:
        return None, None
    return (
        os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
        os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
    )


def _terminate(pid: int) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            return
        for _ in range(10):
            time.sleep(0.05)
            try:
                waited, _status = os.waitpid(pid, os.WNOHANG)
                if waited == pid:
                    return
            except ChildProcessError:
                return


def _read_capped(fd: int, limit: int, deadline: float) -> Tuple[str, bool]:
    """Liest eine Pipe bis zum Ende, aber nie laenger als bis ``deadline``.

    Wichtig: nicht "keine Daten in 0,2 s" als Abbruchgrund - das Kind braucht
    nach dem Start gut eine halbe Sekunde. Abbruch ist EOF (Kind beendet) oder
    die Frist.
    """
    import select

    chunks: List[bytes] = []
    kept = 0
    truncated = False
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if not ready:
            continue
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        if kept < limit:
            take = chunk[: limit - kept]
            chunks.append(take)
            kept += len(take)
        if kept >= limit:
            truncated = True
    try:
        os.close(fd)
    except OSError:
        pass
    return b"".join(chunks).decode("utf-8", "replace"), truncated


# ---------------------------------------------------------------------- Benchmark
class BenchmarkResult:
    """Ergebnis eines Sandbox-Performance-Benchmarks."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.sandbox_time: float = 0.0
        self.native_time: float = 0.0
        self.overhead_percent: float = 0.0
        self.sandbox_result: Optional[SnippetResult] = None
        self.native_result: Optional[SnippetResult] = None
        self.details: Dict[str, Any] = {}


def run_benchmark(
    code: str,
    policy: Policy,
    run_dir: str,
    iterations: int = 5,
    warmup: int = 1,
) -> BenchmarkResult:
    """Misst den Overhead der Sandbox durch Vergleich: gleicher Code im und ohne Sandbox.

    Args:
        code: Python-Code der im Sandbox und nativ ausgeführt wird
        policy: Policy für den Sandbox-Lauf
        run_dir: Verzeichnis für temporäre Dateien
        iterations: Anzahl Messwiederholungen pro Modus
        warmup: Anzahl Warmup-Läufe (werden nicht gewertet)

    Returns:
        BenchmarkResult mit Zeiten, Overhead-Prozent und Details
    """
    result = BenchmarkResult("sandbox_overhead")
    result.details["iterations"] = iterations
    result.details["warmup"] = warmup

    # Warmup (nicht gewertet)
    for _ in range(warmup):
        _run_native_snippet(code, run_dir)
        run_snippet(code, policy, os.path.join(run_dir, f"warmup-{os.urandom(4).hex()}"))

    # Nativ (ohne Sandbox) - mehrfach messen
    native_times: List[float] = []
    for i in range(iterations):
        r = _run_native_snippet(code, os.path.join(run_dir, f"native-{i}"))
        native_times.append(r.seconds)
    result.native_time = round(sum(native_times) / len(native_times), 3)
    result.details["native_times"] = [round(t, 3) for t in native_times]
    result.details["native_min"] = round(min(native_times), 3)
    result.details["native_max"] = round(max(native_times), 3)

    # Im Sandbox - mehrfach messen
    sandbox_times: List[float] = []
    last_sandbox_result = None
    for i in range(iterations):
        sandbox_dir = os.path.join(run_dir, f"sandbox-{i}")
        r = run_snippet(code, policy, sandbox_dir)
        sandbox_times.append(r.seconds)
        last_sandbox_result = r
    result.sandbox_time = round(sum(sandbox_times) / len(sandbox_times), 3)
    result.details["sandbox_times"] = [round(t, 3) for t in sandbox_times]
    result.details["sandbox_min"] = round(min(sandbox_times), 3)
    result.details["sandbox_max"] = round(max(sandbox_times), 3)
    result.sandbox_result = last_sandbox_result

    # Overhead berechnen
    if result.native_time > 0:
        result.overhead_percent = round(
            ((result.sandbox_time - result.native_time) / result.native_time) * 100, 1
        )

    # Schichten-Info aus dem letzten Sandbox-Lauf
    if last_sandbox_result:
        result.details["active_layers"] = last_sandbox_result.jail_report.get("active_layers", [])
        result.details["inactive_layers"] = last_sandbox_result.jail_report.get("inactive_layers", [])

    return result


def _run_native_snippet(code: str, run_dir: str) -> SnippetResult:
    """Führt Code nativ aus (ohne Sandbox, fork aber ohne Namespaces/chroot)."""
    result = SnippetResult()
    os.makedirs(run_dir, exist_ok=True)

    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()

    started = time.time()
    pid = os.fork()
    if pid == 0:
        os.close(out_r)
        os.close(err_r)
        os.dup2(out_w, 1)
        os.dup2(err_w, 2)
        os.close(out_w)
        os.close(err_w)
        try:
            # Minimale Umgebung wie im Sandbox
            os.environ.clear()
            os.environ.update({
                "PATH": "/usr/bin:/bin",
                "HOME": "/tmp",
                "TMPDIR": "/tmp",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONNOUSERSITE": "1",
                "AGORIS_SANDBOX": "0",
                "LANG": "C.UTF-8",
            })
            os.chdir("/tmp")
            os.execv("/usr/bin/python3", ["/usr/bin/python3", "-I", "-B", "-c", code])
        except OSError as exc:
            os.write(2, f"Start fehlgeschlagen: {exc}\n".encode())
            os._exit(71)

    os.close(out_w)
    os.close(err_w)

    # Pipes lesen
    out_data = b""
    err_data = b""
    try:
        while True:
            chunk = os.read(out_r, 65536)
            if not chunk:
                break
            out_data += chunk
    except OSError:
        pass
    try:
        while True:
            chunk = os.read(err_r, 65536)
            if not chunk:
                break
            err_data += chunk
    except OSError:
        pass
    os.close(out_r)
    os.close(err_r)

    _, status = os.waitpid(pid, 0)
    result.exit_code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else None
    result.signal = os.WTERMSIG(status) if os.WIFSIGNALED(status) else None
    result.stdout = out_data.decode("utf-8", "replace")
    result.stderr = err_data.decode("utf-8", "replace")
    result.seconds = round(time.time() - started, 3)

    return result