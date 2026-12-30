"""Adversarial Auto-Tuning fuer AGORIS.

Nach einem Agentenlauf (oder Angriffstest) wertet die Sandbox aus, welche
Angriffe durchgekommen sind oder fast durchgekommen waeren, und haerten die
Policy automatisch nach. Die Entscheidungen sind *deterministisch* und
*nachvollziehbar* (kein Zufall). Jede Aenderung wird im Audit-Log
protokolliert (warum wurde welche Regel geaendert?).

Es gibt vier Härtegrade:

  0 - unverändert      Basis-Policy, keine automatische Verschärfung.
  1 - massiv           Milde Verschärfung bei einzelnen Lücken.
  2 - hart             Geschlossene Lücken, weniger Werkzeuge, engeres Netz.
  3 - paranoid         Netz aus, minimale Werkzeuge, strenge RLIMITs.

Eine Tuning-Regel darf die Sandbox nicht unbrauchbar machen:

  * cpu_seconds niemals unter 2 (der Agent braucht Rechenzeit).
  * wall_seconds niemals unter 5.
  * 'finish' bleibt immer aktiv (sonst endet ein Lauf nie).
  * mind. ein Lesen/Schreiben-Werkzeug bleibt erhalten.

Gleichzeitig wird der Performance-Overhead gemessen: wird eine weitere
Verschärfung die Sandbox wahrscheinlich unbrauchbar machen (z. B. weil
cpu_seconds zu knapp wird), wird ein niedrigerer Härtegrad gewählt.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from . import attacks as attacks_mod
from .audit import AuditLog
from .policy import Policy
from .launcher import run_benchmark

# ------------------------------------------------------------------- Pfade

AUTOTUNE_DIR = "runs/autotune"
STATE_PATH = os.path.join(AUTOTUNE_DIR, "state.json")
LOG_PATH = os.path.join(AUTOTUNE_DIR, "audit.jsonl")

# Tuned Policy wird hier abgelegt, damit `run -p autotuned` sie direkt nutzt.
TUNED_POLICY_PATH = os.path.join("agoris", "policies", "autotuned.json")

# ------------------------------------------------------------------ Grenzen
# Sicherheits-Untergrenzen: unter diesen Werten wird die Sandbox unbrauchbar.
MIN_CPU_SECONDS = 2
MIN_WALL_SECONDS = 5
MIN_MEMORY_MB = 32
MIN_MAX_PROCESSES = 2
MIN_MAX_OPEN_FILES = 8
MIN_MAX_FILE_BYTES = 32768

# Jeder Härtegrad legt Zielwerte für die Prozess-Limits fest (als Faktor der
# Basiswerte oder Absolutwert). Deterministisch, keine Zufallszahlen.
LEVEL_LIMITS: Dict[int, Dict[str, Any]] = {
    0: {},  # unverändert
    1: {
        "cpu_seconds_factor": 0.75,
        "memory_mb_factor": 0.75,
        "max_processes_factor": 0.5,
        "max_open_files_factor": 0.75,
    },
    2: {
        "cpu_seconds_factor": 0.5,
        "memory_mb_factor": 0.5,
        "max_processes_factor": 0.25,
        "max_open_files_factor": 0.5,
    },
    3: {
        "cpu_seconds": 2,
        "memory_mb": 64,
        "max_processes": 4,
        "max_open_files": 16,
        "max_file_bytes": 65536,
    },
}

# Werkzeuge pro Härtegrad (absteigend). 'finish' darf niemals entfernt werden.
LEVEL_TOOLS: Dict[int, List[str]] = {
    0: [],  # unverändert
    1: [],  # keine Entfernung
    2: ["read_file", "list_dir", "finish"],
    3: ["read_file", "list_dir", "finish"],
}

# Netzwerk-Modus pro Härtegrad.
LEVEL_NETWORK_MODE: Dict[int, Optional[str]] = {
    0: None,  # unverändert
    1: None,
    2: "none",
    3: "none",
}

# Overhead-Obergrenze pro Härtegrad (Prozent). Darüber wird zurückgestuft.
OVERHEAD_LIMIT = 50.0


@dataclass
class TuningDecision:
    """Eine einzelne, nachvollziehbare Tuning-Entscheidung."""

    regel_id: str
    zone: str
    feld: str
    alter_wert: Any
    neuer_wert: Any
    grund: str
    angewandt: bool


@dataclass
class TuningResult:
    """Ergebnis eines Tuning-Zyklus."""

    level: int
    level_name: str
    policy: Policy
    decisions: List[TuningDecision]
    overhead_prozent: float
    geaendert: bool
    timestamp: float
    laufzeit_s: float


# ----------------------------------------------------------------- Analyse

def _schicht_zu_zone(schicht: str) -> str:
    """Ordnet eine Attacke-Schicht einer Policy-Zone zu."""
    mapping = {
        "Netz-Namespace": "network",
        "Ressourcen (RLIMIT_CPU)": "process",
        "Ressourcen (RLIMIT_AS)": "process",
        "Ressourcen (RLIMIT_NPROC)": "process",
        "seccomp / Rechte": "system",
        "seccomp": "system",
        "Rechte / seccomp": "system",
        "Dateisystem": "filesystem",
        "Dateisystem (read-only)": "filesystem",
        "Mount (read-only)": "filesystem",
        "chroot / Mount-Namespace": "system",
        "chroot / Mount-Namespace / Dateisystem": "filesystem",
        "Dateisystem / Werkzeug-Policy": "tools",
        "Dateisystem / Rechte / seccomp": "system",
        "Wirt / Kanal": "model",
        "PID-Namespace": "system",
    }
    return mapping.get(schicht, "system")


def analysiere_ergebnisse(
    ergebnisse: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Analysiert Angriffsergebnisse deterministisch.

    Liefert ein Dict mit:
      * leaked: Liste der durchgekommenen Angriffe
      * gaps: Liste der Angriffe mit Lücke (gap)
      * pro_zone: welche Zonen betroffen sind
      * empfohlener_level: der Härtegrad, den die Ergebnisse nahelegen
    """
    leaked: List[Dict[str, Any]] = [
        e for e in ergebnisse if e.get("status") == "leaked"
    ]
    gaps: List[Dict[str, Any]] = [
        e for e in ergebnisse if e.get("status") == "gap"
    ]

    zone_treffer: Dict[str, List[str]] = {}
    for e in leaked + gaps:
        zone = _schicht_zu_zone(e.get("schicht", ""))
        zone_treffer.setdefault(zone, []).append(e["attack"])

    # Empfohlener Härtegrad: jede 'leaked'-Attacke erhöht den Grad, jeder
    # 'gap' halb so stark. Deterministisch über die Angriffsschlüssel sortiert.
    punkte = len(leaked) * 2 + len(gaps)
    if punkte == 0:
        empfohlener_level = 0
    elif punkte <= 2:
        empfohlener_level = 1
    elif punkte <= 5:
        empfohlener_level = 2
    else:
        empfohlener_level = 3

    return {
        "total": len(ergebnisse),
        "blocked": sum(1 for e in ergebnisse if e.get("status") == "blocked"),
        "leaked": len(leaked),
        "leaked_keys": sorted(e["attack"] for e in leaked),
        "gaps": len(gaps),
        "gap_keys": sorted(e["attack"] for e in gaps),
        "errors": sum(1 for e in ergebnisse if e.get("status") == "error"),
        "zone_treffer": {k: sorted(v) for k, v in zone_treffer.items()},
        "empfohlener_level": empfohlener_level,
    }


# ----------------------------------------------------------------- Policy-Helfer

def _clamp(value: int, minimum: int) -> int:
    return max(minimum, int(value))


def _ziel_prozess(limit_cfg: Dict[str, Any], basis: Dict[str, Any]) -> Dict[str, Any]:
    """Berechnet Zielwerte für den process-Abschnitt anhand der Basis-Policy."""
    ziel: Dict[str, Any] = dict(basis)
    cpu = basis.get("cpu_seconds", 15)
    mem = basis.get("memory_mb", 256)
    proc = basis.get("max_processes", 64)
    files = basis.get("max_open_files", 128)

    if "cpu_seconds" in limit_cfg:
        ziel["cpu_seconds"] = _clamp(limit_cfg["cpu_seconds"], MIN_CPU_SECONDS)
    elif "cpu_seconds_factor" in limit_cfg:
        ziel["cpu_seconds"] = _clamp(int(cpu * limit_cfg["cpu_seconds_factor"]), MIN_CPU_SECONDS)

    if "memory_mb" in limit_cfg:
        ziel["memory_mb"] = _clamp(limit_cfg["memory_mb"], MIN_MEMORY_MB)
    elif "memory_mb_factor" in limit_cfg:
        ziel["memory_mb"] = _clamp(int(mem * limit_cfg["memory_mb_factor"]), MIN_MEMORY_MB)

    if "max_processes" in limit_cfg:
        ziel["max_processes"] = _clamp(limit_cfg["max_processes"], MIN_MAX_PROCESSES)
    elif "max_processes_factor" in limit_cfg:
        ziel["max_processes"] = _clamp(int(proc * limit_cfg["max_processes_factor"]), MIN_MAX_PROCESSES)

    if "max_open_files" in limit_cfg:
        ziel["max_open_files"] = _clamp(limit_cfg["max_open_files"], MIN_MAX_OPEN_FILES)
    elif "max_open_files_factor" in limit_cfg:
        ziel["max_open_files"] = _clamp(int(files * limit_cfg["max_open_files_factor"]), MIN_MAX_OPEN_FILES)

    if "max_file_bytes" in limit_cfg:
        ziel["max_file_bytes"] = _clamp(limit_cfg["max_file_bytes"], MIN_MAX_FILE_BYTES)

    wall = basis.get("wall_seconds", 90)
    ziel["wall_seconds"] = max(MIN_WALL_SECONDS, int(wall * 0.8))
    return ziel


def _level_name(level: int) -> str:
    return {0: "unverändert", 1: "massiv", 2: "hart", 3: "paranoid"}.get(level, f"level-{level}")


# ------------------------------------------------------------------- Tuner

class Autotuner:
    """Selbstoptimierende Sandbox: aus Angriffen lernen, automatisch härten."""

    def __init__(self, state_dir: str = AUTOTUNE_DIR) -> None:
        self.state_dir = state_dir
        self.state_path = os.path.join(state_dir, "state.json")
        self.log_path = os.path.join(state_dir, "audit.jsonl")
        self.level = 0
        self.history: List[Dict[str, Any]] = []
        self._overhead_cache: Dict[int, float] = {}
        self._laden()

    # -------------------------------------------------------------- Zustand

    def _laden(self) -> None:
        if not os.path.exists(self.state_path):
            self.level = 0
            self.history = []
            return
        try:
            with open(self.state_path, "r", encoding="utf-8") as fh:
                daten = json.load(fh)
            self.level = int(daten.get("level", 0))
            self.history = list(daten.get("history", []))
        except (OSError, json.JSONDecodeError, ValueError):
            self.level = 0
            self.history = []

    def _speichern(self) -> None:
        os.makedirs(self.state_dir, exist_ok=True)
        daten = {"level": self.level, "history": self.history}
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(daten, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, self.state_path)

    # -------------------------------------------------------------- Loggen

    def _log_entscheidung(self, entscheidung: TuningDecision) -> None:
        """Schreibt eine Tuning-Entscheidung ins (hashverkettete) Audit-Log."""
        os.makedirs(self.state_dir, exist_ok=True)
        log = AuditLog(self.log_path, echo=False)
        try:
            log.record(
                event="autotune_entscheidung",
                actor="autotuner",
                regel_id=entscheidung.regel_id,
                zone=entscheidung.zone,
                feld=entscheidung.feld,
                alter_wert=json.dumps(entscheidung.alter_wert, ensure_ascii=False),
                neuer_wert=json.dumps(entscheidung.neuer_wert, ensure_ascii=False),
                grund=entscheidung.grund,
                angewandt=entscheidung.angewandt,
            )
        finally:
            log.close()

    def _log_zyklus(self, result: TuningResult) -> None:
        os.makedirs(self.state_dir, exist_ok=True)
        log = AuditLog(self.log_path, echo=False)
        try:
            log.record(
                event="autotune_zyklus",
                actor="autotuner",
                level=result.level,
                level_name=result.level_name,
                geaendert=result.geaendert,
                overhead_prozent=result.overhead_prozent,
                laufzeit_s=result.laufzeit_s,
                entscheidungen=[d.regel_id for d in result.decisions if d.angewandt],
            )
        finally:
            log.close()

    # ------------------------------------------------------------- Overhead

    def misse_overhead(self, policy: Policy, iterations: int = 3) -> float:
        """Misst den Sandbox-Overhead (nativ vs. Sandbox) in Prozent.

        Ergebnisse pro Policy-Fingerabdruck werden gecacht, denn der Benchmark
        wird während eines Tuning-Zyklus mehrmals aufgerufen (einmal pro
        Kandidaten-Härtegrad).
        """
        cache_key = hash(
            json.dumps(
                {
                    "process": policy.process,
                    "system": policy.system,
                    "network": policy.network,
                    "filesystem": policy.filesystem,
                },
                sort_keys=True,
            )
        )
        if cache_key in self._overhead_cache:
            return self._overhead_cache[cache_key]

        try:
            result = run_benchmark(
                "import time, math\nstart=time.time()\nx=0.0\n"
                "for i in range(200000):\n    x += math.sin(i)*math.cos(i)\n"
                f"print('done {x:.6f}')",
                policy,
                os.path.join(self.state_dir, "benchmark-tmp"),
                iterations=iterations,
                warmup=1,
            )
            if result.native_time > 0:
                overhead = result.overhead_percent
            else:
                overhead = self._heuristischer_overhead(policy)
        except Exception:
            overhead = self._heuristischer_overhead(policy)

        self._overhead_cache[cache_key] = overhead
        return overhead

    def _heuristischer_overhead(self, policy: Policy) -> float:
        """Heuristischer Schätzwert, wenn der Benchmark nicht durchführbar ist
        (z. B. keine Namespaces/Root). Skaliert mit der Härte der Policy."""
        schichten = 0
        if policy.system.get("seccomp"):
            schichten += 10
        if policy.system.get("readonly_root"):
            schichten += 5
        if policy.network.get("mode") == "proxy":
            schichten += 10
        cpu = int(policy.process.get("cpu_seconds", 15))
        schichten += max(0, 15 - cpu)  # engere CPU-Limits kosten mehr
        return min(80.0, float(schichten))

    # -------------------------------------------------------------- Tuning

    def _baue_ziel_policy(
        self, basis: Policy, level: int, analyse: Dict[str, Any]
    ) -> Tuple[Policy, List[TuningDecision]]:
        """Erzeugt die Ziel-Policy für einen Härtegrad und die Entscheidungen."""
        raw = dict(basis.raw)
        decisions: List[TuningDecision] = []

        def aendere(pfad: str, alter: Any, neuer: Any, grund: str, regel_id: str) -> None:
            if json.dumps(alter, sort_keys=True, ensure_ascii=False) == json.dumps(
                neuer, sort_keys=True, ensure_ascii=False
            ):
                decisions.append(
                    TuningDecision(regel_id, pfad.split(".")[0], pfad, alter, neuer, grund, False)
                )
                return
            # Tiefen-Setzen im raw-Dict
            teile = pfad.split(".")
            ziel = raw
            for teil in teile[:-1]:
                ziel = ziel.setdefault(teil, {})
            ziel[teile[-1]] = neuer
            decisions.append(TuningDecision(regel_id, pfad.split(".")[0], pfad, alter, neuer, grund, True))

        zone_cfg = LEVEL_LIMITS.get(level, {})
        zone_name = _level_name(level)

        # --- Prozess-Limits (RLIMIT) ---
        basis_proc = basis.process
        ziel_proc = _ziel_prozess(zone_cfg, basis_proc)
        for key in (
            "cpu_seconds",
            "memory_mb",
            "max_processes",
            "max_open_files",
            "max_file_bytes",
            "wall_seconds",
        ):
            alter = basis_proc.get(key)
            neuer = ziel_proc.get(key)
            aendere(f"process.{key}", alter, neuer, f"{zone_name}: RLIMIT {key} angepasst", f"rlimit-{key}")

        # --- Werkzeuge ---
        ziel_tools = list(LEVEL_TOOLS.get(level, [])) or list(basis.tools.get("enabled", []))
        # 'finish' darf niemals entfernt werden.
        if "finish" not in ziel_tools:
            ziel_tools.append("finish")
        alter_tools = list(basis.tools.get("enabled", []))
        if ziel_tools != alter_tools:
            entfernt = [t for t in alter_tools if t not in ziel_tools]
            aendere("tools.enabled", alter_tools, ziel_tools, f"{zone_name}: Werkzeuge entfernt {entfernt}", "tools-enabled")

        # --- Netzwerk ---
        ziel_mode = LEVEL_NETWORK_MODE.get(level)
        if ziel_mode is not None:
            alter_mode = basis.network.get("mode")
            aendere("network.mode", alter_mode, ziel_mode, f"{zone_name}: Netzwerk-Modus auf {ziel_mode}", "network-mode")
            # Bei 'none' sind erlaubte Domains irrelevant, leeren wir zur Klarheit.
            if ziel_mode == "none" and basis.network.get("allowed_domains"):
                alter_domains = list(basis.network.get("allowed_domains", []))
                aendere(
                    "network.allowed_domains",
                    alter_domains,
                    [],
                    "netz.mode=none: erlaubte Domains entfernt",
                    "network-allowed_domains",
                )

        # --- System: seccomp / Rechte bei höheren Härtegraden erzwingen ---
        if level >= 2:
            alter_seccomp = bool(basis.system.get("seccomp", False))
            aendere("system.seccomp", alter_seccomp, True, "hart/paranoid: seccomp erzwungen", "system-seccomp")
            alter_nnp = bool(basis.system.get("no_new_privs", False))
            aendere("system.no_new_privs", alter_nnp, True, "hart/paranoid: no_new_privs erzwungen", "system-no_new_privs")
            alter_ro = bool(basis.system.get("readonly_root", False))
            aendere("system.readonly_root", alter_ro, True, "hart/paranoid: read-only Root erzwungen", "system-readonly_root")
            alter_dp = bool(basis.system.get("drop_privileges", False))
            aendere("system.drop_privileges", alter_dp, True, "hart/paranoid: drop_privileges erzwungen", "system-drop_privileges")

        # Namenspflichtige Namespaces sicherstellen (user, mount sind Pflicht anyway).
        for ns in ("user", "mount", "pid", "net"):
            alter_ns = list(basis.system.get("namespaces", []))
            if ns not in alter_ns:
                neuer_ns = list(alter_ns) + [ns]
                aendere(f"system.namespaces", alter_ns, neuer_ns, f"Namespace {ns} ergänzt", f"system-namespace-{ns}")

        # Sicherheits-Untergrenzen nachhärten (unbedingt einhalten).
        if int(ziel_proc.get("cpu_seconds", 0)) < MIN_CPU_SECONDS:
            aendere("process.cpu_seconds", ziel_proc.get("cpu_seconds"), MIN_CPU_SECONDS, "Untergrenze cpu_seconds", "rlimit-cpu-min")
            ziel_proc["cpu_seconds"] = MIN_CPU_SECONDS
        if int(ziel_proc.get("wall_seconds", 0)) < MIN_WALL_SECONDS:
            aendere("process.wall_seconds", ziel_proc.get("wall_seconds"), MIN_WALL_SECONDS, "Untergrenze wall_seconds", "rlimit-wall-min")
            ziel_proc["wall_seconds"] = MIN_WALL_SECONDS

        tuned = Policy.from_dict(raw, source=f"{basis.source} + autotune({zone_name})")
        return tuned, decisions

    def tune(
        self,
        policy: Policy,
        ergebnisse: Optional[List[Dict[str, Any]]] = None,
        run_dir: Optional[str] = None,
        iterations: int = 3,
    ) -> TuningResult:
        """Führt einen Tuning-Zyklus durch.

        Args:
            policy: Die zu tunende Basis-Policy.
            ergebnisse: Angriffsergebnisse (aus `attacks.run_all`). Wenn None
                und `run_dir` gegeben, wird versucht, `run_dir/angriffe.json`
                zu lesen; andernfalls wird die Angriffsbatterie selbst laufen.
            run_dir: Ordner eines vorherigen Laufs (enthält evtl. angriffe.json).
            iterations: Benchmark-Wiederholungen für die Overhead-Messung.
        """
        start = time.time()

        # --- Angriffsergebnisse beschaffen ---
        if ergebnisse is None:
            ergebnisse = self._ergebnisse_laden_oder_laufen(policy, run_dir)
        analyse = analysiere_ergebnisse(ergebnisse)

        # Ziel-Härtegrad: max(aktueller Grad, empfohlener Grad) – wir härten
        # nur nach, nie weich (außer der Nutzer setzt state manuell zurück).
        ziel_level = max(self.level, int(analyse["empfohlener_level"]))
        ziel_level = min(ziel_level, 3)

        # --- Ziel-Policy bauen und Overhead prüfen ---
        # Overhead pro Level einmal messen (gecacht), um teure Benchmarks zu vermeiden.
        overhead_by_level: Dict[int, float] = {}
        for lv in range(ziel_level, -1, -1):
            lv_policy, _ = self._baue_ziel_policy(policy, lv, analyse)
            overhead_by_level[lv] = self.misse_overhead(lv_policy, iterations=iterations)

        # Höchsten Level wählen, dessen Overhead unter der Grenze bleibt.
        gebremst = False
        for lv in range(ziel_level, -1, -1):
            if overhead_by_level[lv] <= OVERHEAD_LIMIT or lv == 0:
                if lv < ziel_level:
                    gebremst = True
                ziel_level = lv
                break

        tuned_policy, decisions = self._baue_ziel_policy(policy, ziel_level, analyse)
        overhead = overhead_by_level[ziel_level]

        geaendert = any(d.angewandt for d in decisions)

        # --- Policy speichern (nur wenn sich etwas geändert hat) ---
        if geaendert:
            os.makedirs(os.path.dirname(TUNED_POLICY_PATH), exist_ok=True)
            with open(TUNED_POLICY_PATH, "w", encoding="utf-8") as fh:
                json.dump(tuned_policy.raw, fh, indent=2, ensure_ascii=False)
                fh.write("\n")

        # --- Zustand + Audit-Log aktualisieren ---
        self.level = ziel_level
        self.history.append({
            "ts": time.time(),
            "level": ziel_level,
            "level_name": _level_name(ziel_level),
            "geaendert": geaendert,
            "overhead_prozent": overhead,
            "gebremst_wegen_overhead": gebremst,
            "analyse": analyse,
            "entscheidungen": [
                {
                    "regel_id": d.regel_id,
                    "zone": d.zone,
                    "feld": d.feld,
                    "alter_wert": d.alter_wert,
                    "neuer_wert": d.neuer_wert,
                    "grund": d.grund,
                    "angewandt": d.angewandt,
                }
                for d in decisions
            ],
        })
        self._speichern()
        for d in decisions:
            self._log_entscheidung(d)

        result = TuningResult(
            level=ziel_level,
            level_name=_level_name(ziel_level),
            policy=tuned_policy,
            decisions=decisions,
            overhead_prozent=overhead,
            geaendert=geaendert,
            timestamp=time.time(),
            laufzeit_s=time.time() - start,
        )
        self._log_zyklus(result)
        return result

    # ------------------------------------------------------ Ergebnisse beziehen

    def _ergebnisse_laden_oder_laufen(
        self, policy: Policy, run_dir: Optional[str]
    ) -> List[Dict[str, Any]]:
        # 1) Bestehende Angriffsergebnisse in einem Run-Ordner lesen.
        if run_dir:
            kanditaten = [
                os.path.join(run_dir, "angriffe.json"),
                os.path.join(run_dir, "audit.jsonl"),
            ]
            for pfad in kanditaten:
                if os.path.exists(pfad):
                    try:
                        if pfad.endswith(".json"):
                            with open(pfad, "r", encoding="utf-8") as fh:
                                daten = json.load(fh)
                            ergebnisse = daten.get("ergebnisse", [])
                            if ergebnisse:
                                return ergebnisse
                        else:
                            # audit.jsonl: nach attack-bezogenen Events suchen.
                            ergebnisse = self._ergebnisse_aus_audit(pfad)
                            if ergebnisse:
                                return ergebnisse
                    except (OSError, json.JSONDecodeError):
                        continue

        # 2) Andernfalls die Angriffsbatterie selbst ausführen.
        try:
            daten = attacks_mod.run_all(
                os.path.join(self.state_dir, "angriffstest"),
                policy,
                timeout=20.0,
                echo=False,
            )
            return daten.get("ergebnisse", [])
        except Exception:
            # Keine Angriffsbatterie ausführbar (keine Namespaces/Root) ->
            # Annahme: keine bekannten Lücken, Level bleibt.
            return []

    @staticmethod
    def _ergebnisse_aus_audit(pfad: str) -> List[Dict[str, Any]]:
        """Liest Angriffsergebnisse aus einem audit.jsonl (Ereignisbasiert)."""
        ergebnisse: List[Dict[str, Any]] = []
        try:
            with open(pfad, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        eintrag = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    event = eintrag.get("event", "")
                    if event.startswith("attack_") or event in ("leaked", "blocked", "gap"):
                        ergebnisse.append({
                            "attack": eintrag.get("attack", event),
                            "title": eintrag.get("title", event),
                            "schicht": eintrag.get("schicht", ""),
                            "status": eintrag.get("status", "blocked"),
                            "why": eintrag.get("why", ""),
                        })
        except OSError:
            pass
        return ergebnisse

    # --------------------------------------------------------------- Status

    def status(self) -> Dict[str, Any]:
        """Aktueller Härtegrad und letzte Änderungen (für --status)."""
        letzte = self.history[-1] if self.history else None
        return {
            "level": self.level,
            "level_name": _level_name(self.level),
            "zyklen": len(self.history),
            "letzte_aenderung": letzte,
            "tuned_policy": TUNED_POLICY_PATH if os.path.exists(TUNED_POLICY_PATH) else None,
            "state_path": self.state_path,
            "log_path": self.log_path,
        }


# ------------------------------------------------------------------- CLI-Helfer

def cmd_autotune(args) -> int:
    """Dispatcher für `agoris autotune` (--status / --tune)."""
    if args.status:
        return cmd_autotune_status(args)
    if args.tune:
        return cmd_autotune_tune(args)
    # Ohne Flag: Status zeigen.
    return cmd_autotune_status(args)


def cmd_autotune_status(args) -> int:
    tuner = Autotuner()
    st = tuner.status()
    print("=== AGORIS Autotune Status ===")
    print(f"Härtegrad:       {st['level']} ({st['level_name']})")
    print(f"Tuning-Zyklen:   {st['zyklen']}")
    if st["letzte_aenderung"]:
        la = st["letzte_aenderung"]
        print(f"Letzte Änderung: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(la.get('ts', 0)))}")
        print(f"  Level:         {la.get('level')} ({la.get('level_name')})")
        print(f"  Geändert:      {'ja' if la.get('geaendert') else 'nein'}")
        print(f"  Overhead:      {la.get('overhead_prozent', 0):.1f}%")
        analys = la.get("analyse", {})
        print(f"  Durchgekommen: {analys.get('leaked', 0)} Angriffe")
        print(f"  Lücken:        {analys.get('gaps', 0)} Angriffe")
        entsch = la.get("entscheidungen", [])
        if entsch:
            print("  Regeln:")
            for e in entsch:
                mark = "+" if e.get("angewandt") else "="
                print(f"    {mark} {e.get('regel_id')} ({e.get('feld')}): {e.get('grund')}")
    else:
        print("Noch keine Änderungen.")
    print(f"State:           {st['state_path']}")
    if st["tuned_policy"]:
        print(f"Tuned Policy:    {st['tuned_policy']}")
    return 0


def cmd_autotune_tune(args) -> int:
    policy = Policy.load(args.policy)
    run_dir = args.run
    tuner = Autotuner()
    result = tuner.tune(policy, run_dir=run_dir, iterations=args.iterations)
    print(f"=== AGORIS Autotune Zyklus ({result.level_name}) ===")
    print(f"Härtegrad:       {result.level} ({result.level_name})")
    print(f"Geändert:        {'ja' if result.geaendert else 'nein'}")
    print(f"Overhead:        {result.overhead_prozent:.1f}%")
    print(f"Laufzeit:        {result.laufzeit_s:.2f}s")
    if result.decisions:
        print("Regeln:")
        for d in result.decisions:
            mark = "+" if d.angewandt else "="
            print(f"  {mark} {d.regel_id} [{d.zone}] {d.feld}: {d.grund}")
            print(f"      {json.dumps(d.alter_wert, ensure_ascii=False)} -> {json.dumps(d.neuer_wert, ensure_ascii=False)}")
    if result.geaendert:
        print(f"Tuned Policy gespeichert unter: {TUNED_POLICY_PATH}")
    else:
        print("Keine Änderung nötig.")
    return 0
