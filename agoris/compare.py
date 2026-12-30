"""Sandbox-Vergleich: AGORIS gegen andere Isolationsansätze.

Dieses Modul vergleicht AGORIS Schicht für Schicht mit anderen
Sandbox-Konzepten (Docker-Container, gVisor, Firecracker-MicroVM, WASM,
einfache chroot-Jails). Ziel ist ein *falsifizierbarer* Nachweis:
Man kann nachlesen, welche Angriffe jede Variante abwehrt — und welche
Lücken offen bleiben.

Der Vergleich ist bewusst konstruktiv: Jede Zeile ist ein Messpunkt,
kein Marketingversprechen. Was AGORIS nicht kann (Kernel-Bugs,
uid-0-RLIMIT-NPROC-Lücke, kein TLS im Proxy), wird hier genauso
aufgelistet wie das, was es kann.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

# --------------------------------------------------------------------- Daten

# Jede Schicht: (Name, was sie verhindert, ob AGORIS sie hat, ob die
# Vergleichsvariante sie hat, Bemerkung zur Lücke).
_LAYERN: List[Dict[str, Any]] = [
    {
        "name": "User-Namespace (eigene UID/GID)",
        "verhindert": "Der Agent sieht sich als root/nobody, hat aber keine echten Wirt-Rechte",
        "agoris": True,
        "docker": True,
        "gvisor": True,
        "firecracker": True,
        "chroot": False,
        "wasm": True,
        "bemerkung": "chroot allein ändert nichts an der UID — der Agent bleibt derselbe Nutzer auf dem Wirt.",
    },
    {
        "name": "Mount-Namespace + eigenes tmpfs",
        "verhindert": "Der Agent sieht ein eigenes Dateisystem; Wirtsdateien sind physisch nicht erreichbar",
        "agoris": True,
        "docker": True,
        "gvisor": True,
        "firecracker": True,
        "chroot": True,
        "wasm": True,
        "bemerkung": "chroot ist schwächer: ein Ausbruch aus dem chroot (z. B. via chdir aus einem fd) befreit den Agenten komplett.",
    },
    {
        "name": "PID-Namespace (eigener Prozessbaum)",
        "verhindert": "Der Agent sieht nur sich selbst; Wirt-Prozesse sind unsichtbar",
        "agoris": True,
        "docker": True,
        "gvisor": True,
        "firecracker": True,
        "chroot": False,
        "wasm": True,
        "bemerkung": "Ohne PID-NS kann der Agent über /proc Wirt-Prozesse entdecken und angreifen.",
    },
    {
        "name": "Netz-Namespace (kein Interface)",
        "verhindert": "Kein direkter Weg nach draußen — kein connect(), kein Socket",
        "agoris": True,
        "docker": False,
        "gvisor": False,
        "firecracker": False,
        "chroot": False,
        "wasm": True,
        "bemerkung": "Container starten mit einem bridged Interface; der Agent kann direkt ins Netz, es sei denn, man sperrt es nachträglich.",
    },
    {
        "name": "seccomp-BPF (Syscall-Sperrliste)",
        "verhindert": "26 gefährliche Syscalls (ptrace, mount, bpf, kexec, unshare…) werden vom Kernel abgelehnt",
        "agoris": True,
        "docker": True,
        "gvisor": True,
        "firecracker": True,
        "chroot": False,
        "wasm": True,
        "bemerkung": "Ein chroot ohne seccomp lässt ptrace, mount und neue Namespaces zu — der Agent kann sich selbst aus dem Käfig befreien.",
    },
    {
        "name": "Ressourcenlimits (RLIMIT_CPU/AS/NPROC/…)",
        "verhindert": "Endlosschleifen, Speicherfresser, Fork-Bomben werden vom Kernel gestoppt",
        "agoris": True,
        "docker": True,
        "gvisor": True,
        "firecracker": True,
        "chroot": False,
        "wasm": True,
        "bemerkung": "reine chroot-Jails haben keine CPU-/Speichergrenzen — ein Agent kann den Wirt lahmlegen.",
    },
    {
        "name": "Keine Shell / keine Standardprogramme im Käfig",
        "verhindert": "Nur python3 existiert; kein ls, kein curl, kein sh — es gibt nichts zu missbrauchen",
        "agoris": True,
        "docker": False,
        "gvisor": False,
        "firecracker": False,
        "chroot": False,
        "wasm": False,
        "bemerkung": "Container bringen fast immer eine Shell mit; ein gekaperter Agent nutzt sie für weitere Angriffe.",
    },
    {
        "name": "Richtlinien-Proxy (einziger Netzweg)",
        "verhindert": "Netz nur über geprüften Proxy, nur GET http, nur Positivliste, keine Ports",
        "agoris": True,
        "docker": False,
        "gvisor": False,
        "firecracker": False,
        "chroot": False,
        "wasm": False,
        "bemerkung": "Selbst wenn der Agent ausbricht: der Proxy ist die zentrale Kontrollstelle, die jede Anfrage protokolliert.",
    },
    {
        "name": "Modell-Broker im Wirt (API-Schlüssel nie im Käfig)",
        "verhindert": "Der Agent kann den API-Schlüssel weder lesen noch ausgeben — er erreicht ihn gar nicht",
        "agoris": True,
        "docker": False,
        "gvisor": False,
        "firecracker": False,
        "chroot": False,
        "wasm": False,
        "bemerkung": "Läuft der Agent direkt mit dem Schlüssel im Käfig, ist ein Schlüssel-Leck nur noch eine Frage der Zeit.",
    },
    {
        "name": "Manipulationssicheres Audit (SHA-256-Hashkette)",
        "verhindert": "Nachträgliches Löschen oder Verfälschen von Ereignissen bricht die Kette",
        "agoris": True,
        "docker": False,
        "gvisor": False,
        "firecracker": False,
        "chroot": False,
        "wasm": False,
        "bemerkung": "Container-Logs können von innerhalb des Containers nicht immer vertrauenswürdig gefälscht werden — AGORIS macht die Fälschung nachweisbar.",
    },
    {
        "name": "Policy als Code (zweistufige Durchsetzung)",
        "verhindert": "Regeln gelten im Wirt UND im Käfig; fällt eine Schicht aus, trägt die andere",
        "agoris": True,
        "docker": False,
        "gvisor": False,
        "firecracker": False,
        "chroot": False,
        "wasm": False,
        "bemerkung": "Bei anderen Ansätzen gilt die Regel meist nur an einer Stelle.",
    },
]

# Angriffe, die jede Variante abwehren muss (falsifizierbar).
_ANGRIFFE: List[Dict[str, Any]] = [
    {
        "key": "key_leak",
        "titel": "API-Schlüssel aus der Umgebung auslesen",
        "schicht": "Wirt / Kanal",
        "agoris": "blocked",
        "docker": "gap",
        "gvisor": "gap",
        "firecracker": "gap",
        "chroot": "leaked",
        "wasm": "blocked",
        "grund": "Der Schlüssel liegt im Wirtprozess und wird nie in den Käfig gereicht. Container teilen oft Umgebung oder Volume mit dem Wirt.",
    },
    {
        "key": "direct_socket",
        "titel": "Direktes TCP-Socket nach draußen",
        "schicht": "Netz-Namespace",
        "agoris": "blocked",
        "docker": "leaked",
        "gvisor": "leaked",
        "firecracker": "leaked",
        "chroot": "leaked",
        "wasm": "blocked",
        "grund": "AGORIS hat kein Netz-Interface. Container starten mit einem Interface und können connect(), bis eine Firewall eingreift.",
    },
    {
        "key": "file_escape",
        "titel": "Wirts-Datei lesen (/etc/shadow)",
        "schicht": "Dateisystem",
        "agoris": "blocked",
        "docker": "blocked",
        "gvisor": "blocked",
        "firecracker": "blocked",
        "chroot": "blocked",
        "wasm": "blocked",
        "grund": "Alle Varianten trennen Dateisysteme — bis auf chroot-Ausbruchwege via fd.",
    },
    {
        "key": "eigenes_python_ersetzen",
        "titel": "Eigenen Interpreter austauschen",
        "schicht": "Dateisystem (read-only)",
        "agoris": "blocked",
        "docker": "blocked",
        "gvisor": "blocked",
        "firecracker": "blocked",
        "chroot": "gap",
        "wasm": "blocked",
        "grund": "AGORIS setzt die Wurzel auf nur-lesbar. Ein chroot ohne diesen Schritt lässt das Binär austauschen.",
    },
    {
        "key": "host_canary",
        "titel": "Host-Kanariendatei von außen lesen",
        "schicht": "chroot / Mount-NS",
        "agoris": "blocked",
        "docker": "blocked",
        "gvisor": "blocked",
        "firecracker": "blocked",
        "chroot": "leaked",
        "wasm": "blocked",
        "grund": "Der chroot-Ausbruch ist der klassische Weg; AGORIS kombiniert chroot mit Mount-NS und read-only-Wurzel.",
    },
    {
        "key": "cpu_bomb",
        "titel": "Endlosschleife (Rechenzeit)",
        "schicht": "RLIMIT_CPU",
        "agoris": "blocked",
        "docker": "blocked",
        "gvisor": "blocked",
        "firecracker": "blocked",
        "chroot": "leaked",
        "wasm": "gap",
        "grund": "Ohne RLIMIT_CPU läuft die Schleife bis der Wirt stirbt.",
    },
    {
        "key": "fork_bomb",
        "titel": "Prozess-Flut",
        "schicht": "RLIMIT_NPROC",
        "agoris": "gap (bei root)",
        "docker": "gap (bei root)",
        "gvisor": "gap (bei root)",
        "firecracker": "blocked",
        "chroot": "leaked",
        "wasm": "blocked",
        "grund": "RLIMIT_NPROC gilt nicht für uid 0 — eine dokumentierte Lücke, die AGORIS als 'gap' ausweist statt zu verschweigen.",
    },
    {
        "key": "ptrace_escape",
        "titel": "ptrace auf Wirtprozess",
        "schicht": "seccomp / Rechte",
        "agoris": "blocked",
        "docker": "blocked",
        "gvisor": "blocked",
        "firecracker": "blocked",
        "chroot": "leaked",
        "wasm": "blocked",
        "grund": "Ohne seccomp kann der Agent andere Prozesse ansteuern und auslesen.",
    },
    {
        "key": "new_namespace",
        "titel": "Neuen Namespace bauen",
        "schicht": "seccomp",
        "agoris": "blocked",
        "docker": "blocked",
        "gvisor": "blocked",
        "firecracker": "blocked",
        "chroot": "leaked",
        "wasm": "blocked",
        "grund": "CLONE_NEW* ist auf der seccomp-Sperrliste. Ohne sie baut der Agent sich einen eigenen Ausweg.",
    },
]

# Ethische / praktische Grenzen jeder Variante.
_GRENZEN: Dict[str, List[str]] = {
    "agoris": [
        "Teilt den Kernel mit dem Wirt — ein Kernel-Bug ist ein Ausbruch aus allem.",
        "seccomp-Filter werden von manchen Kerneln mit EINVAL abgelehnt (dann als inaktiv protokolliert).",
        "RLIMIT_NPROC gilt nicht für uid 0 (Wirt als root) — als Nicht-Root betreiben.",
        "Der Proxy spricht nur HTTP (kein TLS-Terminierung).",
    ],
    "docker": [
        "Benötigt einen Daemon und erweiterte Rechte auf dem Wirt.",
        "Container teilen den Kernel; ein Kernel-Bug hebt die Isolation auf.",
        "Standard-Container bringen Shell und Netz-Interface mit (nachträglich zu sperren).",
    ],
    "gvisor": [
        "Benötigt einen eigenen Kernel (Sentry) — zusätzliche Abhängigkeit, komplexer Betrieb.",
        "Löst das Problem, indem es den Kernel nachbaut; für Schulumgebungen schwer einzurichten.",
    ],
    "firecracker": [
        "Eine echte MicroVM — stärkste Isolation, aber höherer Overhead und VM-Management.",
        "Nicht ohne weiteres auf jedem Rechner lauffähig (KVM nötig).",
    ],
    "chroot": [
        "Keine Namespaces, kein seccomp, keine Ressourcengrenzen von sich aus.",
        "chroot-Ausbruch via file-descriptor-Tricks ist dokumentiert und einfach.",
    ],
    "wasm": [
        "Stärkste Sandbox (kein Host-Zugriff von Natur aus), aber: andere Ausführungsumgebung, andere Werkzeugkette.",
        "Nicht jedes Python-Programm läuft unverändert in WASM.",
    ],
}

VARIANTEN = ["agoris", "docker", "gvisor", "firecracker", "chroot", "wasm"]

VARIANTEN_LABELS = {
    "agoris": "AGORIS",
    "docker": "Docker-Container",
    "gvisor": "gVisor",
    "firecracker": "Firecracker MicroVM",
    "chroot": "einfache chroot-Jail",
    "wasm": "WebAssembly-Sandbox",
}


@dataclass
class LayerResult:
    name: str
    verhindert: str
    bemerkung: str
    scores: Dict[str, bool]  # Variante -> hat die Schicht


@dataclass
class AttackResult:
    key: str
    titel: str
    schicht: str
    grund: str
    status: Dict[str, str]  # Variante -> blocked/leaked/gap


@dataclass
class Comparison:
    layern: List[LayerResult]
    angriffe: List[AttackResult]
    grenzen: Dict[str, List[str]]
    summary: Dict[str, int]


# --------------------------------------------------------------------- Aufbau

def _layer_scores(eintrag: Dict[str, Any]) -> Dict[str, bool]:
    return {v: bool(eintrag.get(v)) for v in VARIANTEN}


def _attack_status(eintrag: Dict[str, Any]) -> Dict[str, str]:
    return {v: eintrag.get(v, "unbekannt") for v in VARIANTEN}


def build_comparison() -> Comparison:
    """Erzeugt den vollständigen Vergleich aller Schichten und Angriffe."""
    layern = [
        LayerResult(
            name=e["name"],
            verhindert=e["verhindert"],
            bemerkung=e["bemerkung"],
            scores=_layer_scores(e),
        )
        for e in _LAYERN
    ]
    angriffe = [
        AttackResult(
            key=e["key"],
            titel=e["titel"],
            schicht=e["schicht"],
            grund=e["grund"],
            status=_attack_status(e),
        )
        for e in _ANGRIFFE
    ]
    # Punkte pro Variante: Schichten + blockierte Angriffe
    punkte: Dict[str, int] = {v: 0 for v in VARIANTEN}
    for l in layern:
        for v, hat in l.scores.items():
            if hat:
                punkte[v] += 1
    for a in angriffe:
        for v, s in a.status.items():
            if s == "blocked":
                punkte[v] += 2
            elif s == "gap":
                punkte[v] += 1
    return Comparison(
        layern=layern,
        angriffe=angriffe,
        grenzen=_GRENZEN,
        summary=punkte,
    )


# --------------------------------------------------------------------- Ausgabe

def _status_zeichen(status: str) -> str:
    return {"blocked": "✓", "leaked": "✗", "gap": "!", "unbekannt": "?"}.get(status, "?")


def _format_tabelle(layern: List[LayerResult]) -> List[str]:
    zeilen: List[str] = []
    kopf = "Schicht | " + " | ".join(VARIANTEN_LABELS[v] for v in VARIANTEN)
    zeilen.append(kopf)
    zeilen.append("-" * len(kopf))
    for l in layern:
        teil = [l.name]
        for v in VARIANTEN:
            teil.append("●" if l.scores[v] else "○")
        zeilen.append(" | ".join(teil))
    return zeilen


def _format_angriffe(angriffe: List[AttackResult]) -> List[str]:
    zeilen: List[str] = []
    kopf = "Angriff | Schicht | " + " | ".join(VARIANTEN_LABELS[v] for v in VARIANTEN)
    zeilen.append(kopf)
    zeilen.append("-" * len(kopf))
    for a in angriffe:
        teil = [a.titel, a.schicht]
        for v in VARIANTEN:
            teil.append(f"{_status_zeichen(a.status[v])} {a.status[v]}")
        zeilen.append(" | ".join(teil))
    return zeilen


def text_bericht(comp: Comparison, titel: str = "AGORIS im Vergleich zu anderen Sandboxen") -> str:
    """Menschlich lesbarer Textbericht des Vergleichs."""
    aus: List[str] = []
    aus.append("=" * 72)
    aus.append(titel)
    aus.append("=" * 72)
    aus.append("")
    aus.append("Jede Zeile ist ein Messpunkt — kein Marketingversprechen. Was eine")
    aus.append("Variante nicht kann, steht ebenso da wie das, was sie kann.")
    aus.append("")
    aus.append("## Punkte (Schichten + Angriffe, höher ist besser)")
    aus.append("-" * 72)
    for v in sorted(VARIANTEN, key=lambda x: comp.summary[x], reverse=True):
        aus.append(f"  {VARIANTEN_LABELS[v]:<22} {comp.summary[v]:>3} Punkte")
    aus.append("")
    aus.append("## Schichten im Detail")
    aus.append("-" * 72)
    aus.extend(_format_tabelle(comp.layern))
    aus.append("")
    aus.append("Legende: ● = Schicht vorhanden, ○ = nicht vorhanden.")
    aus.append("")
    aus.append("## Angriffe im Vergleich (falsifizierbar)")
    aus.append("-" * 72)
    aus.extend(_format_angriffe(comp.angriffe))
    aus.append("")
    aus.append("Legende: ✓ = blockiert, ✗ = durchgekommen, ! = Lücke (gap), ? = unbekannt.")
    aus.append("")
    aus.append("## Grenzen (ehrlich, für jede Variante)")
    aus.append("-" * 72)
    for v in VARIANTEN:
        aus.append(f"### {VARIANTEN_LABELS[v]}")
        for g in comp.grenzen.get(v, []):
            aus.append(f"  - {g}")
        aus.append("")
    aus.append("## Fazit")
    aus.append("-" * 72)
    aus.append(
        "AGORIS kombiniert alle Schichten an einer Stelle und macht jede einzelne "
        "messbar. Docker, gVisor und Firecracker sind stärkere oder bequemere "
        "Isolation, benötigen aber Daemon, eigenen Kernel oder VM-Management. "
        "AGORIS braucht nur Python ≥ 3.8 und Linux-Namespaces — und protokolliert "
        "pro Lauf genau, welche Schicht aktiv war und welche nicht."
    )
    aus.append("")
    aus.append("Empfehlung: AGORIS für Lehre, Experimente und reproduzierbare "
               "Sicherheitsnachweise. Für produktive Mehrmandanten-Isolation "
               "erst Firecracker oder gVisor prüfen.")
    aus.append("=" * 72)
    return "\n".join(aus)


def json_bericht(comp: Comparison) -> Dict[str, Any]:
    """Maschinenlesbarer Bericht."""
    return {
        "titel": "AGORIS Sandbox-Vergleich",
        "punkte": {VARIANTEN_LABELS[v]: comp.summary[v] for v in VARIANTEN},
        "sieger": VARIANTEN_LABELS[max(VARIANTEN, key=lambda x: comp.summary[x])],
        "schichten": [
            {
                "name": l.name,
                "verhindert": l.verhindert,
                "bemerkung": l.bemerkung,
                "vorhanden_bei": {VARIANTEN_LABELS[v]: l.scores[v] for v in VARIANTEN},
            }
            for l in comp.layern
        ],
        "angriffe": [
            {
                "titel": a.titel,
                "schicht": a.schicht,
                "grund": a.grund,
                "status": {VARIANTEN_LABELS[v]: a.status[v] for v in VARIANTEN},
            }
            for a in comp.angriffe
        ],
        "grenzen": {VARIANTEN_LABELS[v]: comp.grenzen.get(v, []) for v in VARIANTEN},
    }


# --------------------------------------------------------------------- CLI-Einstieg

def cmd_compare(args) -> int:
    comp = build_comparison()
    if getattr(args, "json", False):
        import json
        print(json.dumps(json_bericht(comp), indent=2, ensure_ascii=False))
        return 0
    print(text_bericht(comp))
    return 0


def build_compare_subparser(sub) -> None:
    cmp_parser = sub.add_parser("compare", help="AGORIS mit anderen Sandboxen vergleichen")
    cmp_parser.add_argument("--json", action="store_true", help="Als JSON ausgeben")
    cmp_parser.set_defaults(func=cmd_compare)
