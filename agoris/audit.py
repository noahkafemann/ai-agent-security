"""Manipulationssicheres Audit-Log (Hash-Kette, JSONL).

Jeder Eintrag enthaelt den SHA-256-Hash seines Vorgaengers. Wer spaeter einen
Eintrag entfernt oder veraendert, bricht die Kette - und genau das ist fuer die
Auswertung eines Experiments der entscheidende Punkt: ein Protokoll, dem man
nicht glauben muss, sondern dem man nachweisen kann, dass es unveraendert ist.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional

try:  # post-quantum Signaturen (optional, nur wenn ein Schlüssel vorliegt)
    from . import pqcrypto as pqcrypto_mod
except ImportError:  # pragma: no cover - falls Modul nicht auffindbar
    pqcrypto_mod = None

GENESIS = "0" * 64


def _canonical(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


@dataclass
class AuditEntry:
    seq: int
    ts: float
    event: str
    actor: str
    data: Dict[str, Any]
    prev: str
    digest: str
    # Post-quantum Signatur (optional; alte Einträge ohne diese Felder bleiben
    # abwärtskompatibel und werden nicht Teil der SHA-256-Hashkette).
    pq_alg: Optional[str] = None
    pq_key_id: Optional[str] = None
    pq_pub: Optional[str] = None
    pq_sig: Optional[str] = None

    def to_json(self) -> str:
        payload: Dict[str, Any] = {
            "seq": self.seq,
            "ts": round(self.ts, 6),
            "event": self.event,
            "actor": self.actor,
            "data": self.data,
            "prev": self.prev,
            "digest": self.digest,
        }
        if self.pq_sig is not None:
            payload["pq_alg"] = self.pq_alg
            payload["pq_key_id"] = self.pq_key_id
            payload["pq_pub"] = self.pq_pub
            payload["pq_sig"] = self.pq_sig
        return _canonical(payload)


@dataclass
class AuditLog:
    """Hash-verkettetes Ereignisprotokoll.

    Der Hash laeuft ueber ``seq | ts | event | actor | data | prev`` und bindet
    damit Zeitstempel, Inhalt *und* Vorgaenger aneinander. Ein nachtraeglicher
    Eingriff in die Mitte der Kette wird beim Verifizieren sichtbar.

    Wenn ``pq_paar`` angegeben ist, bekommt jeder neu geschriebene Eintrag
    zusatzlich eine post-quantum Signatur (WOTS-SHA256). Das öffentliche
    Schlüssellement wird mitprotokolliert, sodass die Verifikation ohne
    Geheimdaten auskommt. Alte Einträge ohne PQ-Signatur bleiben unverändert
    und abwärtskompatibel.
    """

    path: str
    _last: str = GENESIS
    _seq: int = 0
    _fh: Optional[Any] = field(default=None, repr=False)
    echo: bool = True
    pq_paar: Optional[Any] = field(default=None, repr=False)
    readonly: bool = False

    def __post_init__(self) -> None:
        directory = os.path.dirname(os.path.abspath(self.path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        exists = os.path.exists(self.path) and os.path.getsize(self.path) > 0
        if self.readonly:
            self._fh = None
        else:
            self._fh = open(self.path, "a", encoding="utf-8")
        if exists:
            for entry in self.read_all():
                self._last = entry.digest
                self._seq = entry.seq
        if not self.readonly:
            try:
                os.chmod(self.path, 0o444)
            except OSError:
                pass

    # ------------------------------------------------------------------ write
    def record(self, event: str, actor: str = "host", **data: Any) -> AuditEntry:
        if self.readonly:
            raise RuntimeError("AuditLog ist im Read-Only-Modus - record() nicht moeglich")
        self._seq += 1
        ts = time.time()
        prev = self._last
        body = _canonical(
            {"seq": self._seq, "ts": round(ts, 6), "event": event, "actor": actor, "data": data}
        )
        digest = hashlib.sha256(f"{prev}:{body}".encode("utf-8")).hexdigest()
        eintrag_dict: Dict[str, Any] = {
            "seq": self._seq,
            "ts": round(ts, 6),
            "event": event,
            "actor": actor,
            "data": data,
            "prev": prev,
            "digest": digest,
        }
        # Post-quantum Signatur über den Eintragsinhalt (ohne die PQ-Felder selbst).
        if self.pq_paar is not None and pqcrypto_mod is not None:
            sig_felder = pqcrypto_mod.eintrag_signieren(self.pq_paar, eintrag_dict)
            eintrag_dict["pq_alg"] = sig_felder["pq_alg"]
            eintrag_dict["pq_key_id"] = sig_felder["pq_key_id"]
            eintrag_dict["pq_pub"] = sig_felder["pq_pub"]
            eintrag_dict["pq_sig"] = sig_felder["pq_sig"]
        entry = AuditEntry(**eintrag_dict)
        assert self._fh is not None
        self._fh.write(entry.to_json() + "\n")
        self._fh.flush()
        self._last = digest
        if self.echo:
            print(f"[audit] {event:<22} {actor:<12} {_short(data)}", flush=True)
        return entry

    # ------------------------------------------------------------------- read
    def read_all(self) -> List[AuditEntry]:
        entries: List[AuditEntry] = []
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        entries.append(AuditEntry(**json.loads(line)))
        except FileNotFoundError:
            return []
        return entries

    def verify(self, pq: bool = False) -> Dict[str, Any]:
        """Prueft die Kette.

        Args:
            pq: Wenn True, werden zusätzlich die post-quantum Signaturen
                geprüft. Einträge ohne PQ-Signatur erzeugen eine Warnung,
                brechen die Prüfung aber nicht ab (abwärtskompatibel).

        Liefert einen kurzen Befund für Bericht/Website.
        """
        prev = GENESIS
        problems: List[str] = []
        pq_problems: List[str] = []
        pq_warnings: List[str] = []
        count = 0
        pq_signed = 0
        for entry in self.read_all():
            body = _canonical(
                {
                    "seq": entry.seq,
                    "ts": round(entry.ts, 6),
                    "event": entry.event,
                    "actor": entry.actor,
                    "data": entry.data,
                }
            )
            expected = hashlib.sha256(f"{prev}:{body}".encode("utf-8")).hexdigest()
            if expected != entry.digest:
                problems.append(f"#{entry.seq}: Hash weicht ab (Eintrag veraendert)")
            if entry.prev != prev:
                problems.append(f"#{entry.seq}: prev-Verweis inkonsistent")
            prev = entry.digest
            count += 1

            if pq:
                if pqcrypto_mod is None:
                    pq_warnings.append(f"#{entry.seq}: pqcrypto-Modul nicht verfügbar")
                elif entry.pq_sig is None or entry.pq_pub is None:
                    pq_warnings.append(f"#{entry.seq}: keine PQ-Signatur (vor PQ erstellt)")
                else:
                    pq_signed += 1
                    eintrag = {
                        "seq": entry.seq,
                        "ts": entry.ts,
                        "event": entry.event,
                        "actor": entry.actor,
                        "data": entry.data,
                        "prev": entry.prev,
                        "digest": entry.digest,
                        "pq_alg": entry.pq_alg,
                        "pq_key_id": entry.pq_key_id,
                        "pq_pub": entry.pq_pub,
                        "pq_sig": entry.pq_sig,
                    }
                    gueltig, meldung = pqcrypto_mod.eintrag_verifizieren(eintrag)
                    if not gueltig:
                        pq_problems.append(f"#{entry.seq}: {meldung}")
        ergebnis: Dict[str, Any] = {
            "entries": count,
            "valid": not problems,
            "problems": problems,
            "head": prev,
        }
        if pq:
            ergebnis.update(
                {
                    "pq_valid": not pq_problems,
                    "pq_problems": pq_problems,
                    "pq_warnings": pq_warnings,
                    "pq_entries_signed": pq_signed,
                    "pq_entries_total": count,
                }
            )
        return ergebnis

    def verify_pq(self) -> Dict[str, Any]:
        """Komplexe PQ-Verifikation als eigenständiger Aufruf."""
        return self.verify(pq=True)


    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None


def _short(data: Dict[str, Any], width: int = 68) -> str:
    text = _canonical(data)
    return text if len(text) <= width else text[: width - 1] + "…"


def iter_verified(path: str) -> Iterator[AuditEntry]:
    prev = GENESIS
    for entry in AuditLog(path, echo=False).read_all():
        yield entry
        prev = entry.digest