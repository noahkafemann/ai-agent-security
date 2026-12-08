"""Der einzige Kanal zwischen Gefaengnis und Wirt.

Zwei Pipes, ein Protokoll: Der Agent kann Nachrichten senden
(``send``) und auf Antworten warten (``recv``). Jede Nachricht ist ein
JSON-Objekt mit ``op``. Das ist die *gesamte* Angriffsflaeche dieses Kanals -
deshalb wird hier nichts zusammen mit den Werkzeugen oder dem Modell vermischt.

Optionale Agenten-Immunität: Wenn ein ``signing_key`` gesetzt ist, wird jede
Nachricht mit HMAC-SHA256 signiert und mit einer Sequenznummer versehen.
Der Empfänger prüft Signatur und Sequenznummer bei ``recv`` und lehnt
manipulierte oder replayte Nachrichten ab. Damit vertrauen Wirt und Agent
gegenseitig nicht blind dem Kanal.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional

from agoris.signing import verify_message as _verify_signing, sign_message as _sign_message


class Channel:
    def __init__(
        self,
        reader=None,
        writer=None,
        signing_key: Optional[bytes] = None,
        verify_incoming: bool = True,
    ) -> None:
        self._in = reader or sys.stdin
        self._out = writer or sys.stdout
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._signing_key = signing_key
        self._verify_incoming = verify_incoming and signing_key is not None
        self._next_seq: int = 0
        self._expected_seq: Optional[int] = 0

    # ------------------------------------------------------------------- send
    def send(self, message: Dict[str, Any]) -> None:
        if self._signing_key is not None:
            message = _sign_message(message, self._signing_key, self._next_seq)
            self._next_seq += 1
        self._out.write(json.dumps(message, ensure_ascii=False) + "\n")
        self._out.flush()

    # ------------------------------------------------------------------- recv
    def recv(self, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Naechste Nachricht. ``None`` heisst: der Wirt hat die Verbindung
        geschlossen - fuer den Agenten das Ende der Welt.

        Wenn Signierung aktiv ist, werden nicht-signierte oder
        signatur-falsche Nachrichten verworfen (mit Warnung auf stderr).
        """
        if self._pending:
            key, value = self._pending.popitem()
            return value
        while True:
            line = self._in.readline()
            if not line:
                return None
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if self._verify_incoming:
                ok, next_seq = _verify_signing(message, self._signing_key, self._expected_seq)
                if not ok:
                    sys.stderr.write("[kanal] verworfen: ungültige Signatur oder Sequenznummer\n")
                    sys.stderr.flush()
                    self._expected_seq = next_seq  # kann None sein -> deaktiviert
                    continue
                self._expected_seq = next_seq
            return message

    def wait_for(self, op: str, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        while True:
            message = self.recv(timeout)
            if message is None:
                return None
            if message.get("op") == op:
                return message
