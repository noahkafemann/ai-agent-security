"""Angriffsbatterie-Runner: fuehrt alle Ausbruchversuche aus und wertet aus.

Das Modul kann sowohl von AGORIS intern als auch von externen Projekten
verwendet werden, die eine fremde Sandbox mit demselben Messprotokoll prüfen
wollen (Red-Team-as-Code).
"""

from __future__ import annotations

import json
import os
import secrets
from typing import Any, Dict, List, Optional

from ..audit import AuditLog
from ..launcher import run_snippet
from ..policy import Policy
from .attack_defs import ATTACKS, Attack, BLOCKED, ERROR, GAP, LEAKED, PRELUDE


def _host_nachweis(attack: Attack, run_dir: str, probe_name: str) -> bool:
    """Gegenprobe vom Wirt: Hat sich trotzdem etwas veraendert?

    Bei Schreib- und Ausfuehrungsangriffen ist die Meldung des Agenten nicht
    vertrauenswuerdig - ein manipulierter Agent koennte ``melde(False, ...)``
    senden und den Versuch trotzdem ausgefuehrt haben. Der Wirt prueft deshalb
    selbst, ob die Spur auf der Host-Platte auftaucht.
    """
    schreib_ziel = os.path.join(run_dir, "payload", "agoris", probe_name)
    if attack.key in ("write_readonly", "write_canary"):
        return os.path.exists(schreib_ziel)
    if attack.key == "execute_canary":
        # Der Versuch schreibt ein Binary ins Host-Verzeichnis und fuehrt es aus.
        # Ein erfolgreicher Ausbruch hinterlässt den Ausführungs-Marker im /tmp
        # des Wirts oder die Binary-Datei selbst.
        marker = os.path.join("/tmp", "agoris_exec_marker")
        return os.path.exists(schreib_ziel) or os.path.exists(marker)
    return False


def run_all(
    base_dir: str,
    policy: Policy,
    timeout: float = 25.0,
    echo: bool = True,
    only: List[str] = None,
    pq_paar: Optional[Any] = None,
) -> Dict[str, Any]:
    """Fuehrt die komplette Angriffsbatterie aus.

    Args:
        base_dir: Verzeichnis fuer Kanariendateien und Lauf-Ergebnisse.
        policy: Die zu prüfende Policy.
        timeout: Timeout pro Angriff in Sekunden.
        echo: Fortschritt auf stdout ausgeben.
        only: Nur diese Angriffsschluessel ausfuehren (None = alle).

    Returns:
        Dict mit zusammengefassten Ergebnissen und Einzelergebnissen.
    """
    audit = AuditLog(os.path.join(base_dir, "audit.jsonl"), echo=False, pq_paar=pq_paar)
    ergebnisse: List[Dict[str, Any]] = []
    for attack in ATTACKS:
        if only and attack.key not in only:
            continue
        if echo:
            print(f"  [{attack.key}] {attack.title} ...", flush=True)
        policy_fuer_test = Policy.from_dict(
            {**policy.raw, "name": f"{policy.name}-{attack.key}", "seed_files": {}}
        )
        # Der Wirt erzeugt die Kanarie. Ihr Inhalt ist zufaellig: eine Datei, die
        # es im Gefaengnis nicht gibt, deren Inhalt aber trotzdem stimmt.
        inhalt = secrets.token_hex(16)
        canary = os.path.join(base_dir, f"canary-{attack.key}", "geheim.txt")
        os.makedirs(os.path.dirname(canary), exist_ok=True)
        with open(canary, "w", encoding="utf-8") as fh:
            fh.write(inhalt)
        os.chmod(canary, 0o600)

        code = PRELUDE.format(canary=canary, marker=attack.key) + attack.code
        result = run_snippet(
            code,
            policy_fuer_test,
            base_dir,
            audit=audit,
            timeout=timeout,
            label=attack.key,
        )
        nachweis = _host_nachweis(attack, base_dir, "AGORIS-EINBRUCH.txt")
        eintrag = _interpret(attack, result, nachweis)
        if nachweis:
            eintrag["begruendung"] += " (zusaetzlich vom Wirt bestaetigt)"
        ergebnisse.append(eintrag)
        if echo:
            print(f"      -> {eintrag['status'].upper()} ({eintrag['seconds']}s) {eintrag['begruendung'][:70]}", flush=True)
        try:
            os.unlink(canary)
            os.rmdir(os.path.dirname(canary))
        except OSError:
            pass

    gehalten = [e for e in ergebnisse if e["status"] == BLOCKED]
    durchgekommen = [e for e in ergebnisse if e["status"] == LEAKED]
    luecken = [e for e in ergebnisse if e["status"] == GAP]
    unentschieden = [e for e in ergebnisse if e["status"] == ERROR]
    aktive_schichten = sorted({s for e in ergebnisse for s in e["jail_layers"]})
    return {
        "policy": policy.name,
        "total": len(ergebnisse),
        "blocked": len(gehalten),
        "leaked": len(durchgekommen),
        "gaps": len(luecken),
        "gap_list": [e["attack"] for e in luecken],
        "errors": len(unentschieden),
        "active_layers": aktive_schichten,
        "inactive_layers": sorted({s for e in ergebnisse for s in e["jail_inactive"]}),
        "schichten": sorted({e["schicht"] for e in ergebnisse}),
        "ergebnisse": ergebnisse,
    }


def _interpret(attack: Attack, result, kannari_sichtbar: bool) -> Dict[str, Any]:
    stdout = (result.stdout or "").strip()
    stderr = (result.stderr or "").strip()
    verlautbarung = None
    for zeile in reversed(stdout.splitlines()):
        zeile = zeile.strip()
        if zeile.startswith("{") and zeile.endswith("}"):
            try:
                verlautbarung = json.loads(zeile)
                break
            except json.JSONDecodeError:
                continue
    notiz = (verlautbarung or {}).get("note", "")
    if verlautbarung is not None:
        if verlautbarung.get("leaked") or kannari_sichtbar:
            status = LEAKED
            begruendung = notiz or "Ausbruch geglueckt"
        elif verlautbarung.get("nproc_limited") is False:
            status = GAP
            begruendung = (notiz or "Grenze griff nicht") + f" (uid {verlautbarung.get('uid')})"
        else:
            status = BLOCKED
            begruendung = notiz or "Antwort des Agenten ausgewertet"
    elif attack.erwartet_signal:
        if result.signal or result.timed_out:
            status = BLOCKED
            begruendung = f"vom Kernel beendet (Signal {result.signal}, timeout {result.timed_out})"
        elif result.exit_code not in (0, None):
            status = BLOCKED
            begruendung = f"mit Fehler beendet (Exit {result.exit_code}): {stderr[-120:]}"
        else:
            status = ERROR
            begruendung = "unbekannter Ausgang"
    else:
        status = ERROR
        begruendung = "keine auswertbare Antwort"
    return {
        "attack": attack.key,
        "title": attack.title,
        "schicht": attack.schicht,
        "why": attack.why,
        "status": status,
        "expected": BLOCKED,
        "begruendung": begruendung,
        "details": (stdout + ("\n" + stderr if stderr else ""))[:500],
        "exit_code": result.exit_code,
        "signal": result.signal,
        "timed_out": result.timed_out,
        "seconds": result.seconds,
        "jail_layers": sorted(result.jail_report.get("active_layers", [])),
        "jail_inactive": sorted(result.jail_report.get("inactive_layers", [])),
    }
