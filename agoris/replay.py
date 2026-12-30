"""Audit-Replay / Time-Travel für AGORIS.

Spielt ein Audit-Log schrittweise wieder ab – Ereignis für Ereignis,
mit originalen Zeitstempeln. Ermöglicht forensische Analyse:
„Was ist in Schritt 7 genau passiert? Welcher Befehl hat zu welchem
Fehler geführt?"

Andere Sandboxen liefern nur statische Logs. AGORIS lässt sich die
Vergangenheit zeitgenau wiederabspielen.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional

from .audit import AuditLog


class ReplayEvent:
    """Ein einzelnes wiederabgespieltes Ereignis."""
    def __init__(self, seq: int, ts: float, event: str, actor: str, data: Dict[str, Any]) -> None:
        self.seq = seq
        self.ts = ts
        self.event = event
        self.actor = actor
        self.data = data

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "event": self.event,
            "actor": self.actor,
            "data": self.data,
        }


class AuditReplayer:
    """Spielt ein Audit-Log schrittweise wieder ab."""

    def __init__(self, audit_path: str) -> None:
        self.audit_path = audit_path
        self.events: List[ReplayEvent] = []
        self._load()

    def _load(self) -> None:
        log = AuditLog(self.audit_path, echo=False)
        entries = log.read_all()
        log.close()
        for e in entries:
            self.events.append(
                ReplayEvent(e.seq, e.ts, e.event, e.actor, dict(e.data))
            )

    def replay(
        self,
        realtime: bool = False,
        filter_event: Optional[str] = None,
        filter_actor: Optional[str] = None,
        from_seq: int = 1,
        to_seq: Optional[int] = None,
    ) -> List[ReplayEvent]:
        """Gibt gefilterte Ereignisse zurück.

        Wenn realtime=True, werden die ursprünglichen Zeitabstände
        zwischen Ereignissen simuliert (Sleep).
        """
        filtered = [
            e for e in self.events
            if e.seq >= from_seq
            and (to_seq is None or e.seq <= to_seq)
            and (filter_event is None or e.event == filter_event)
            and (filter_actor is None or e.actor == filter_actor)
        ]

        if realtime and len(filtered) > 1:
            prev_ts = filtered[0].ts
            for e in filtered[1:]:
                delay = e.ts - prev_ts
                if delay > 0:
                    time.sleep(min(delay, 5.0))  # max 5s pro Schritt
                prev_ts = e.ts

        return filtered

    def report(self) -> Dict[str, Any]:
        event_counts: Dict[str, int] = {}
        actor_counts: Dict[str, int] = {}
        for e in self.events:
            event_counts[e.event] = event_counts.get(e.event, 0) + 1
            actor_counts[e.actor] = actor_counts.get(e.actor, 0) + 1

        return {
            "audit_path": self.audit_path,
            "total_events": len(self.events),
            "first_seq": self.events[0].seq if self.events else 0,
            "last_seq": self.events[-1].seq if self.events else 0,
            "duration_seconds": round(self.events[-1].ts - self.events[0].ts, 3) if len(self.events) > 1 else 0,
            "event_counts": event_counts,
            "actor_counts": actor_counts,
        }


# ------------------------------------------------------------------ CLI-Helfer

def cmd_replay(args) -> int:
    """Spielt ein Audit-Log wieder ab."""
    replayer = AuditReplayer(args.audit_log)
    events = replayer.replay(
        realtime=args.realtime,
        filter_event=args.event,
        filter_actor=args.actor,
        from_seq=args.from_seq,
        to_seq=args.to_seq,
    )

    report = replayer.report()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print()

    for e in events:
        ts_str = time.strftime("%H:%M:%S", time.localtime(e.ts))
        print(
            f"[{ts_str}] seq={e.seq:>4} actor={e.actor:<10} event={e.event:<25} "
            f"{json.dumps(e.data, ensure_ascii=False)[:120]}"
        )

    return 0


def build_replay_subparser(sub) -> None:
    rp = sub.add_parser("replay", help="Audit-Log schrittweise wiederabspielen (Time-Travel)")
    rp.add_argument("audit_log", help="Pfad zur audit.jsonl")
    rp.add_argument("--realtime", action="store_true", help="Originale Zeitabstände simulieren")
    rp.add_argument("--event", help="Nur dieses Event-Typ anzeigen")
    rp.add_argument("--actor", help="Nur diesen Actor anzeigen")
    rp.add_argument("--from-seq", type=int, default=1, help="Ab dieser Seq-Nummer")
    rp.add_argument("--to-seq", type=int, help="Bis zu dieser Seq-Nummer")
    rp.set_defaults(func=cmd_replay)
