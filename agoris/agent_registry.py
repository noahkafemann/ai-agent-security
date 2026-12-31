"""Agenten-Registry für AGORIS.

Die Registry verwaltet verfügbare Agenten-Templates und Agenten-Instanzen.
Ein Agenten-Template ist eine Python-Datei, die das AGORIS-Kanalprotokoll
spricht (stdin/stdout JSON Lines, siehe agoris/runtime/protocol.py).

Mit der Registry kann man ganz einfach viele Agenten verwalten:

* ``python3 agoris.py agents list``   - alle verfügbaren Agenten anzeigen
* ``python3 agoris.py agents add <name> <pfad>`` - einen eigenen Agenten registrieren
* ``python3 agoris.py agents run <name> "Aufgabe"`` - einen Agenten starten
* ``python3 agoris.py agents swarm <name1>,<name2> "Aufgabe"`` - mehrere Agenten parallel

Built-in Templates liegen unter ``agoris/agents/`` und werden automatisch
erkannt. Eigene Agenten werden unter ``~/.agoris/agents/`` (oder
``$XDG_CONFIG_HOME/agoris/agents``) gespeichert.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

AGORIS_DIR = Path.home() / ".agoris"
AGENT_DIR = AGORIS_DIR / "agents"
TEMPLATE_DIR = Path(__file__).parent / "agents"
BUILTIN_MARKER = "__builtin__"


@dataclass
class AgentEntry:
    """Ein registrierter Agent."""

    name: str
    path: str
    kind: str  # "builtin" oder "user"
    description: str = ""
    version: str = "1.0"
    policy: str = "minimal"
    max_steps: int = 10
    tags: List[str] = field(default_factory=list)
    created_at: Optional[str] = None


class AgentRegistry:
    """Verwaltet alle Agenten (built-in + benutzerdefiniert)."""

    def __init__(self) -> None:
        self._builtin_cache: Dict[str, AgentEntry] = {}
        self._user_cache: Dict[str, AgentEntry] = {}
        self._load_builtin()
        self._load_user()

    # ------------------------------------------------------------------ Laden
    def _load_builtin(self) -> None:
        """Lädt alle Built-in Templates aus agoris/agents/."""
        if not TEMPLATE_DIR.is_dir():
            return
        for datei in sorted(TEMPLATE_DIR.iterdir()):
            if not datei.is_file() or not datei.suffix == ".py":
                continue
            name = datei.stem
            entry = AgentEntry(
                name=name,
                path=str(datei),
                kind="builtin",
                description=self._lese_beschreibung(datei),
                version="1.0",
                policy="minimal",
                max_steps=10,
                tags=["builtin", "template"],
            )
            self._builtin_cache[name] = entry

    def _load_user(self) -> None:
        """Lädt benutzerdefinierte Agenten aus dem Konfigurationsverzeichnis."""
        if not AGENT_DIR.is_dir():
            return
        for datei in sorted(AGENT_DIR.iterdir()):
            if not datei.is_file() or not datei.suffix == ".py":
                continue
            name = datei.stem
            meta_pfad = AGENT_DIR / f"{name}.json"
            meta: Dict[str, Any] = {}
            if meta_pfad.exists():
                try:
                    meta = json.loads(meta_pfad.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    meta = {}
            entry = AgentEntry(
                name=name,
                path=str(datei),
                kind="user",
                description=meta.get("description", ""),
                version=str(meta.get("version", "1.0")),
                policy=str(meta.get("policy", "minimal")),
                max_steps=int(meta.get("max_steps", 10)),
                tags=list(meta.get("tags", ["user"])),
                created_at=meta.get("created_at"),
            )
            self._user_cache[name] = entry

    # ------------------------------------------------------------------ Abfragen
    def list(self, builtin: bool = True, user: bool = True) -> List[AgentEntry]:
        """Gibt alle registrierten Agenten zurück."""
        ergebnis: List[AgentEntry] = []
        if builtin:
            ergebnis.extend(self._builtin_cache.values())
        if user:
            ergebnis.extend(self._user_cache.values())
        ergebnis.sort(key=lambda e: (e.kind, e.name))
        return ergebnis

    def get(self, name: str) -> Optional[AgentEntry]:
        """Liefert einen Agenten nach Namen (built-in hat Vorrang vor user)."""
        if name in self._builtin_cache:
            return self._builtin_cache[name]
        return self._user_cache.get(name)

    def available_names(self) -> List[str]:
        """Alle Agenten-Namen als sortierte Liste."""
        return sorted(set(self._builtin_cache) | set(self._user_cache))

    # ------------------------------------------------------------------ Registrieren
    def add(
        self,
        name: str,
        pfad: str,
        description: str = "",
        policy: str = "minimal",
        max_steps: int = 10,
        tags: Optional[List[str]] = None,
        overwrite: bool = False,
    ) -> AgentEntry:
        """Registriert einen benutzerdefinierten Agenten.

        Die Datei wird nach ``~/.agoris/agents/<name>.py`` kopiert, eine
        passende Metadatei ``<name>.json`` wird daneben angelegt.
        """
        if tags is None:
            tags = ["user"]

        src = Path(pfad)
        if not src.is_file():
            raise FileNotFoundError(f"Agenten-Datei nicht gefunden: {pfad}")

        AGENT_DIR.mkdir(parents=True, exist_ok=True)
        ziel = AGENT_DIR / f"{name}.py"
        if ziel.exists() and not overwrite:
            raise FileExistsError(
                f"Agent '{name}' existiert bereits. Mit --force überschreiben."
            )

        shutil.copy2(src, ziel)
        # Ausführbar machen
        modus = ziel.stat().st_mode
        ziel.chmod(modus | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        import time as _time

        meta = {
            "description": description or f"Benutzerdefinierter Agent '{name}'",
            "policy": policy,
            "max_steps": max_steps,
            "tags": tags,
            "version": "1.0",
            "created_at": _time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        (AGENT_DIR / f"{name}.json").write_text(
            json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8"
        )

        # Cache aktualisieren
        self._user_cache[name] = AgentEntry(
            name=name,
            path=str(ziel),
            kind="user",
            description=meta["description"],
            version=meta["version"],
            policy=policy,
            max_steps=max_steps,
            tags=tags,
            created_at=meta["created_at"],
        )
        return self._user_cache[name]

    def remove(self, name: str) -> bool:
        """Entfernt einen benutzerdefinierten Agenten. Built-ins können nicht entfernt werden."""
        if name in self._builtin_cache:
            raise ValueError(f"Built-in Agent '{name}' kann nicht entfernt werden.")
        entry = self._user_cache.get(name)
        if not entry:
            return False
        pfad = Path(entry.path)
        meta_pfad = AGENT_DIR / f"{name}.json"
        for datei in (pfad, meta_pfad):
            if datei.exists():
                datei.unlink()
        del self._user_cache[name]
        return True

    # ------------------------------------------------------------------ Hilfen
    @staticmethod
    def _lese_beschreibung(pfad: Path) -> str:
        """Liest die erste Docstring-Zeile einer Python-Datei als Beschreibung."""
        try:
            inhalt = pfad.read_text(encoding="utf-8")
        except OSError:
            return ""
        start = inhalt.find('"""')
        if start < 0:
            return ""
        ende = inhalt.find('"""', start + 3)
        if ende < 0:
            return ""
        block = inhalt[start + 3 : ende].strip()
        return block.split("\n")[0] if block else ""

    def init_builtin_templates(self, zielverzeichnis: Optional[str] = None) -> List[str]:
        """Kopiert alle Built-in Templates in ein Zielverzeichnis (z. B. ein Projekt)."""
        if zielverzeichnis is None:
            zielverzeichnis = str(Path.cwd() / "agents")
        ziel = Path(zielverzeichnis)
        ziel.mkdir(parents=True, exist_ok=True)
        kopiert: List[str] = []
        for datei in TEMPLATE_DIR.iterdir():
            if datei.is_file() and datei.suffix == ".py":
                shutil.copy2(datei, ziel / datei.name)
                kopiert.append(str(ziel / datei.name))
        return kopiert


# Singleton
registry = AgentRegistry()


def cli_list(builtin: bool = True, user: bool = True) -> int:
    """CLI-Hilfsfunktion: listet Agenten aus."""
    from agoris import style

    eintraege = registry.list(builtin=builtin, user=user)
    if not eintraege:
        print(style.warning("Keine Agenten gefunden."))
        print(style.info("Built-in Templates liegen unter agoris/agents/."))
        print(style.info("Eigene Agenten werden unter ~/.agoris/agents/ gespeichert."))
        return 0

    print(style.header("Verfügbare Agenten:"))
    print()
    for e in eintraege:
        art = style.info("[builtin]") if e.kind == "builtin" else style.info("[user]")
        print(f"  {style.bold(e.name):<20} {art}  {e.description}")
        if e.tags:
            print(f"                   tags: {', '.join(e.tags)}  policy: {e.policy}  max_steps: {e.max_steps}")
    print()
    print(style.info(f"Insgesamt {len(eintraege)} Agenten."))
    print(style.info("Befehle: agents add <name> <pfad> | agents run <name> 'Aufgabe' | agents swarm <a>,<b> 'Aufgabe'"))
    return 0


def cli_add(
    name: str,
    pfad: str,
    description: str = "",
    policy: str = "minimal",
    max_steps: int = 10,
    tags: Optional[str] = None,
    force: bool = False,
) -> int:
    """CLI-Hilfsfunktion: registriert einen Agenten."""
    from agoris import style

    tagliste = [t.strip() for t in tags.split(",")] if tags else ["user"]
    try:
        registry.add(
            name=name,
            pfad=pfad,
            description=description,
            policy=policy,
            max_steps=max_steps,
            tags=tagliste,
            overwrite=force,
        )
    except (FileExistsError, FileNotFoundError) as exc:
        print(style.error(str(exc)))
        return 2
    print(style.success(f"Agent '{name}' registriert unter {registry.get(name).path}"))
    return 0


def cli_remove(name: str) -> int:
    """CLI-Hilfsfunktion: entfernt einen Agenten."""
    from agoris import style

    try:
        erfolgreich = registry.remove(name)
    except ValueError as exc:
        print(style.error(str(exc)))
        return 2
    if erfolgreich:
        print(style.success(f"Agent '{name}' entfernt."))
        return 0
    print(style.warning(f"Agent '{name}' nicht gefunden."))
    return 1


def cli_init_templates(ziel: Optional[str] = None) -> int:
    """CLI-Hilfsfunktion: kopiert Built-in Templates in ein Verzeichnis."""
    from agoris import style

    kopiert = registry.init_builtin_templates(ziel)
    print(style.success(f"{len(kopiert)} Template(s) kopiert nach {ziel or 'agents/'}:"))
    for pfad in kopiert:
        print(f"  {pfad}")
    return 0
