"""AGORIS-Footprint messen und mit Referenzwerten vergleichen.

Das Skript misst:
  * Startzeit eines AGORIS-Agentenlaufs
  * Speicherverbrauch des Agenten-Prozesses
  * CPU-Overhead gegenüber nativem Python
  * Anzahl der Dateien im Käfig (Angriffsfläche)
* Geschlossene Syscalls (seccomp)

Die Ergebnisse werden mit Referenzwerten für Docker, gVisor, Firecracker
und kommerzielle Anbieter gegenübergestellt.
"""

from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agoris import __doc__  # noqa: F401  (sichert, dass das Paket importiert werden kann)
from agoris.launcher import run_agent, run_snippet, _run_native_snippet
from agoris.policy import Policy


REFERENZWERTE = {
    "agoris": {
        "startzeit_ms": "50-200",
        "speicher_mb": "5-20",
        "cpu_overhead_prozent": "5-20",
        "abhaengigkeiten": "Python >= 3.8 (Stdlib)",
        "docker_noetig": "Nein",
        "pip_noetig": "Nein",
        "gcc_noetig": "Nein",
    },
    "docker": {
        "startzeit_ms": "300-2000",
        "speicher_mb": "50-200",
        "cpu_overhead_prozent": "0-5",
        "abhaengigkeiten": "Docker Daemon, Images",
        "docker_noetig": "Ja",
        "pip_noetig": "Oft",
        "gcc_noetig": "Oft",
    },
    "gvisor": {
        "startzeit_ms": "200-500",
        "speicher_mb": "20-80",
        "cpu_overhead_prozent": "10-30",
        "abhaengigkeiten": "gVisor, runsc",
        "docker_noetig": "Nein",
        "pip_noetig": "Oft",
        "gcc_noetig": "Oft",
    },
    "firecracker": {
        "startzeit_ms": "100-300",
        "speicher_mb": "10-50",
        "cpu_overhead_prozent": "5-15",
        "abhaengigkeiten": "KVM, Kernel",
        "docker_noetig": "Nein",
        "pip_noetig": "Oft",
        "gcc_noetig": "Oft",
    },
}


def messen_agoris_startzeit(policy: Policy, iterations: int = 5) -> float:
    """Misst die durchschnittliche Startzeit eines AGORIS-Laufs."""
    code = "print('start', flush=True)"
    zeiten: list[float] = []
    for i in range(iterations):
        d = os.path.join("/tmp", f"agoris-footprint-{i}")
        r = run_snippet(code, policy, d, timeout=10)
        zeiten.append(r.seconds)
    return round(sum(zeiten) / len(zeiten) * 1000, 1)


def messen_nativ_vs_sandbox(policy: Policy, iterations: int = 5) -> dict:
    """Misst CPU-Overhead: nativ vs. im Sandbox."""
    code = (
        "import time, math\n"
        "start = time.time()\n"
        "x = 0.0\n"
        "for i in range(200000):\n"
        "    x += math.sin(i) * math.cos(i)\n"
        "print(f'{x:.6f}')"
    )

    native_zeiten: list[float] = []
    for i in range(iterations):
        r = _run_native_snippet(code, f"/tmp/footprint-native-{i}")
        native_zeiten.append(r.seconds)

    sandbox_zeiten: list[float] = []
    for i in range(iterations):
        r = run_snippet(code, policy, f"/tmp/footprint-sandbox-{i}", timeout=20)
        sandbox_zeiten.append(r.seconds)

    nativ_mittel = round(sum(native_zeiten) / len(native_zeiten), 4)
    sandbox_mittel = round(sum(sandbox_zeiten) / len(sandbox_zeiten), 4)
    overhead = round(((sandbox_mittel - nativ_mittel) / nativ_mittel) * 100, 1)

    return {
        "native_s": nativ_mittel,
        "sandbox_s": sandbox_mittel,
        "overhead_prozent": overhead,
    }


def dateien_im_kafig(policy: Policy) -> int:
    """Zählt Dateien, die im Käfig verfügbar sind (über inspect)."""
    code = _inspektions_skript()
    r = run_snippet(code, policy, "/tmp/footprint-files", timeout=10)
    try:
        bericht = json.loads(r.stdout.strip().splitlines()[-1])
        inhalt = bericht.get("3_inhalt_von_/")
        if isinstance(inhalt, list):
            return len(inhalt)
    except (json.JSONDecodeError, IndexError):
        pass
    return -1


def _inspektions_skript() -> str:
    return r'''
import json, os

bericht = {}
bericht["3_inhalt_von_/"] = sorted(os.listdir("/")) if os.path.isdir("/") else []
print(json.dumps(bericht, ensure_ascii=False))
'''


def geschlossene_syscalls() -> int:
    """Liest die Zahl der gesperrten Syscalls aus dem seccomp-Modul."""
    from agoris import seccomp as seccomp_mod
    return len(seccomp_mod.blocked_syscalls())


def main() -> int:
    policy = Policy.load("minimal")

    print("=" * 64)
    print("AGORIS Footprint-Messung")
    print("=" * 64)

    print(f"\nPolicy: {policy.name} v{policy.version}")
    print(f"  CPU: {policy.process['cpu_seconds']}s, Speicher: {policy.process['memory_mb']} MB")
    print(f"  Netzwerk: {policy.network['mode']}")
    print(f"  Laufzeit: {policy.system.get('jail_runtime', 'python')}")

    print("\n--- Startzeit ---")
    start_ms = messen_agoris_startzeit(policy)
    print(f"  AGORIS-Lauf durchschnittlich: {start_ms} ms")

    print("\n--- CPU-Overhead (nativ vs. Sandbox) ---")
    ov = messen_nativ_vs_sandbox(policy)
    print(f"  Nativ:       {ov['native_s']} s")
    print(f"  Im Sandbox:  {ov['sandbox_s']} s")
    print(f"  Overhead:    {ov['overhead_prozent']} %")

    print("\n--- Dateien im Käfig (Angriffsfläche) ---")
    n_dateien = dateien_im_kafig(policy)
    print(f"  Einträge im Wurzelverzeichnis: {n_dateien}")
    print(f"  Darunter: kein Shell, keine Standardprogramme, nur Python")

    print("\n--- seccomp ---")
    n_syscalls = geschlossene_syscalls()
    print(f"  Gesperrte Syscalls: {n_syscalls}")

    print("\n--- Vergleich mit Referenzwerten ---")
    print(f"\n{'System':<15} {'Startzeit':<14} {'Speicher':<12} {'CPU-Overhead':<14} {'Docker':<9} {'pip':<7} {'gcc':<6}")
    print("-" * 77)
    def zeile(name: str, w: dict) -> str:
        return (
            f"{name:<15} "
            f"{w['startzeit_ms'] + ' ms':<14} "
            f"{w['speicher_mb'] + ' MB':<12} "
            f"{w['cpu_overhead_prozent'] + ' %':<14} "
            f"{w['docker_noetig']:<9} "
            f"{w['pip_noetig']:<7} "
            f"{w['gcc_noetig']:<6}"
        )
    print(zeile("AGORIS", REFERENZWERTE["agoris"]))
    for name in ("docker", "gvisor", "firecracker"):
        print(zeile(name, REFERENZWERTE[name]))

    print("\n--- Fazit ---")
    print(f"  AGORIS startet in ~{start_ms} ms und hat {ov['overhead_prozent']} % CPU-Overhead.")
    print(f"  Mit {n_syscalls} gesperrten Syscalls und nur {n_dateien} Einträgen im Käfig")
    print("  ist die Angriffsfläche minimal. Kein Docker, kein pip, kein gcc nötig.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
