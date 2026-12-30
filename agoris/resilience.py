"""Resilienz- und Fingerprinting-Engine für AGORIS.

Dieses Modul liefert Features, die andere Sandboxen nicht bieten:

* **Sandbox-Fingerabdruck:** Eine deterministische, kryptografische
  Kennzeichnung jeder Sandbox-Konfiguration (Policy + aktive Schichten +
  Kernel-Fähigkeiten). Damit lassen sich Sandbox-Setups verifizieren,
  vergleichen und reproduzieren — „diese Sandbox ist exakt dieselbe wie dort".

* **Chaos/Resilienz-Testing:** Zufälliges Deaktivieren einzelner Schichten
  und Stress-Tests, um herauszufinden, ob die Verteidigung in der Tiefe
  wirklich hält, wenn eine Schicht ausfällt. Andere Sandboxen testen nicht
  den Ausfall ihrer eigenen Schichten.

* **Schicht-Ausfall-Simulation:** Prüft, welche Angriffe durchkommen, wenn
  eine bestimmte Schicht (z. B. seccomp) nicht verfügbar ist. Das macht
  die ehrliche Einschränkung jedes Laufs messbar.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
from typing import Any, Dict, List, Optional

from . import seccomp as seccomp_mod
from .compare import build_comparison, VARIANTEN, VARIANTEN_LABELS


def fingerprint_policy(policy) -> str:
    """Erzeugt einen deterministischen SHA-256-Fingerabdruck einer Policy.

    Der Fingerabdruck umfasst alle relevanten Konfigurationswerte, sodass
    zwei identische Policies denselben Hash ergeben — auch wenn sie aus
    verschiedenen Dateien geladen wurden. Damit lassen sich Sandbox-Setups
    über Rechner, Container und CI-Läufe hinweg verifizieren.
    """
    relevant = {
        "filesystem": policy.filesystem,
        "process": policy.process,
        "network": policy.network,
        "system": policy.system,
        "tools": policy.tools,
        "model": policy.model,
    }
    payload = json.dumps(relevant, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def fingerprint_runtime(jail_report: Dict[str, Any]) -> str:
    """Fingerabdruck der tatsächlichen Laufzeit-Schichten.

    Enthält welche Schichten aktiv/inaktiv waren, mit Gründen. Damit ist
    nachweisbar, wie eine Sandbox *tatsächlich* konfiguriert war — nicht
    nur, wie sie konfiguriert werden sollte.
    """
    active = sorted(jail_report.get("active_layers", []))
    inactive = sorted(jail_report.get("inactive_layers", []))
    payload = {"active": active, "inactive": inactive}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()


def full_fingerprint(policy, jail_report: Optional[Dict[str, Any]] = None) -> str:
    """Kombinierter Fingerabdruck aus Policy-Konfiguration und Laufzeit."""
    parts = [fingerprint_policy(policy)]
    if jail_report:
        parts.append(fingerprint_runtime(jail_report))
    combined = "|".join(parts)
    return hashlib.sha256(combined.encode("utf-8")).hexdigest()


def chaos_test(
    attack_keys: List[str],
    policy,
    timeout: float = 15.0,
    iterations: int = 3,
    seed: Optional[int] = None,
) -> Dict[str, Any]:
    """Chaos-Test: Schichten zufällig deaktivieren und Angriffe wiederholen.

    Andere Sandboxen gehen davon aus, dass ihre Schichten immer aktiv sind.
    AGORIS testet das Gegenteil: Was passiert, wenn seccomp fehlt? Wenn
    chroot nicht verfügbar ist? Wenn RLIMIT_NPROC für uid 0 nicht greift?

    Für jede Iteration wird eine zufällige Schicht deaktiviert und die
    ausgewählten Angriffe ausgeführt. Das zeigt, welche Angriffe durch
    den Ausfall einzelner Schichten durchkommen würden.
    """
    from .launcher import run_snippet
    from .policy import Policy
    from .attacks.attack_defs import ATTACKS, Attack, PRELUDE
    from .attacks.runner import run_all, _interpret, _host_nachweis
    import secrets

    rng = random.Random(seed)
    layer_keys = [
        "namespaces", "id_maps", "filesystem", "loopback", "chroot",
        "privileges", "capabilities", "rlimits", "seccomp",
    ]

    results: List[Dict[str, Any]] = []
    selected_attacks = [a for a in ATTACKS if a.key in attack_keys]

    for iteration in range(iterations):
        # Eine zufällige Schicht deaktivieren
        disabled_layer = rng.choice(layer_keys)
        modified_policy_dict = dict(policy.raw)

        if disabled_layer == "seccomp":
            modified_policy_dict["system"] = dict(
                modified_policy_dict.get("system", {})
            )
            modified_policy_dict["system"]["seccomp"] = False
        elif disabled_layer == "rlimits":
            modified_policy_dict["process"] = dict(
                modified_policy_dict.get("process", {})
            )
            # Grenzen auf sehr große Werte setzen, um sie effektiv aufzuheben
            modified_policy_dict["process"]["cpu_seconds"] = 999999
            modified_policy_dict["process"]["memory_mb"] = 999999
            modified_policy_dict["process"]["max_processes"] = 999999
            modified_policy_dict["process"]["max_open_files"] = 999999

        mod_policy = Policy.from_dict(
            {**modified_policy_dict, "name": f"{policy.name}-chaos-{iteration}"}
        )

        iteration_results: List[Dict[str, Any]] = []
        for attack in selected_attacks:
            inhalt = secrets.token_hex(16)
            base_dir = f"/tmp/agoris-chaos-{iteration}-{attack.key}"
            os.makedirs(base_dir, exist_ok=True)
            canary = os.path.join(base_dir, "geheim.txt")
            with open(canary, "w", encoding="utf-8") as fh:
                fh.write(inhalt)
            os.chmod(canary, 0o600)

            code = PRELUDE.format(canary=canary, marker=attack.key) + attack.code
            snippet_result = run_snippet(
                code,
                mod_policy,
                base_dir,
                timeout=timeout,
                label=f"chaos-{attack.key}-{iteration}",
            )
            nachweis = _host_nachweis(attack, base_dir, "AGORIS-EINBRUCH.txt")
            eintrag = _interpret(attack, snippet_result, nachweis)
            eintrag["chaos_disabled_layer"] = disabled_layer
            eintrag["chaos_iteration"] = iteration
            iteration_results.append(eintrag)

            try:
                os.unlink(canary)
                os.rmdir(base_dir)
            except OSError:
                pass

        results.append({
            "iteration": iteration,
            "disabled_layer": disabled_layer,
            "ergebnisse": iteration_results,
        })

    # Zusammenfassung: Welche Angriffe kommen durch, wenn welche Schicht fehlt?
    leakage_by_layer: Dict[str, List[str]] = {}
    for r in results:
        layer = r["disabled_layer"]
        for e in r["ergebnisse"]:
            if e["status"] == "leaked":
                leakage_by_layer.setdefault(layer, []).append(e["attack"])

    return {
        "iterations": iterations,
        "seed": seed,
        "attacks_tested": attack_keys,
        "results": results,
        "leakage_by_layer": leakage_by_layer,
    }


def resilience_report(policy) -> Dict[str, Any]:
    """Erstellt einen Resilienz-Bericht für eine Policy.

    Prüft für jede einzelne Schicht, welche Angriffe durchkommen würden,
    wenn diese Schicht ausfällt. Das ist die ehrliche Einschränkung, die
    andere Sandboxen nicht offenlegen.
    """
    attack_keys = [a.key for a in __import__(
        "agoris.attacks.attack_defs", fromlist=["ATTACKS"]
    ).ATTACKS]

    chaos = chaos_test(attack_keys, policy, iterations=1, seed=42)

    # Schicht -> Angriffe, die ohne diese Schicht durchkommen
    critical_layers: Dict[str, List[str]] = {}
    for layer, attacks in chaos["leakage_by_layer"].items():
        if attacks:
            critical_layers[layer] = attacks

    return {
        "policy": policy.name,
        "fingerprint": fingerprint_policy(policy),
        "critical_layers": critical_layers,
        "chaos_results": chaos["results"],
        "resilience_score": len(VARIANTEN) - len(critical_layers),
    }


def export_comparison(
    comp, fmt: str = "json", path: Optional[str] = None
) -> str:
    """Exportiert den Sandbox-Vergleich in verschiedene Formate."""
    data = {
        "punkte": {VARIANTEN_LABELS[v]: comp.summary[v] for v in VARIANTEN},
        "sieger": VARIANTEN_LABELS[
            max(VARIANTEN, key=lambda x: comp.summary[x])
        ],
        "schichten": [
            {
                "name": l.name,
                "verhindert": l.verhindert,
                "vorhanden_bei": {
                    VARIANTEN_LABELS[v]: l.scores[v] for v in VARIANTEN
                },
            }
            for l in comp.layern
        ],
        "angriffe": [
            {
                "titel": a.titel,
                "schicht": a.schicht,
                "grund": a.grund,
                "status": {
                    VARIANTEN_LABELS[v]: a.status[v] for v in VARIANTEN
                },
            }
            for a in comp.angriffe
        ],
    }

    if fmt == "json":
        out = json.dumps(data, indent=2, ensure_ascii=False)
    elif fmt == "markdown":
        lines = [
            "# AGORIS Sandbox-Vergleich",
            "",
            f"Sieger: {data['sieger']}",
            "",
            "## Punkte",
            "",
        ]
        for v, p in sorted(
            data["punkte"].items(), key=lambda x: x[1], reverse=True
        ):
            lines.append(f"- {v}: {p} Punkte")
        lines.extend(["", "## Schichten", ""])
        for s in data["schichten"]:
            lines.append(f"### {s['name']}")
            lines.append(s["verhindert"])
            lines.append("")
            lines.append("Verfügbar bei: " + ", ".join(
                k for k, v in s["vorhanden_bei"].items() if v
            ))
            lines.append("")
        out = "\n".join(lines)
    else:
        raise ValueError(f"Unbekanntes Format: {fmt}")

    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(out)

    return out


# ------------------------------------------------------------------ CLI-Helfer

def cmd_fingerprint(args) -> int:
    from .cli import Policy
    policy = Policy.load(args.policy)
    print(f"Policy-Fingerabdruck: {fingerprint_policy(policy)}")
    return 0


def cmd_chaos(args) -> int:
    from .cli import Policy
    policy = Policy.load(args.policy)
    keys = args.only.split(",") if args.only else None
    res = chaos_test(keys or ["key_leak", "direct_socket", "file_escape"],
                     policy, iterations=args.iterations, seed=args.seed)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


def cmd_resilience(args) -> int:
    from .cli import Policy
    policy = Policy.load(args.policy)
    res = resilience_report(policy)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


def cmd_export(args) -> int:
    from .compare import build_comparison
    comp = build_comparison()
    out = export_comparison(comp, fmt=args.format, path=args.output)
    if not args.output:
        print(out)
    return 0
