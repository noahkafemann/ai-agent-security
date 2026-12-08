"""Kryptografische Signierung der Kanalnachrichten (Agenten-Immunität).

Der Wirt und der Agent teilen einen geheimen Schlüssel. Jede Nachricht über
den Pipe-Kanal erhält eine HMAC-SHA256-Signatur. Der Empfänger prüft sie,
bevor er die Nachricht verarbeitet. Damit kann ein kompromittierter Zwischenschritt
(oder ein bösartiger Agent, der vorgibt, der Wirt zu sein) keine falschen
Werkzeug-Ergebnisse oder Modell-Antworten einspeisen.

Replay-Schutz: Jede Nachricht enthält eine monoton steigende Sequenznummer.
Der Empfänger merkt sich die letzte gesehene Nummer und lehnt ältere oder
doppelte Nachrichten ab.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any, Dict, Optional, Tuple


def load_channel_key() -> Optional[bytes]:
    """Lädt den Kanal-Schlüssel aus der Umgebung oder generiert einen Zufalls-Schlüssel.

    Der Schlüssel wird vom Wirt beim Start generiert und im Config-Objekt an den
    Agenten übergeben. Ohne Umgebungsvariable wird ein zufälliger Schlüssel
    erzeugt, der nur für den aktuellen Lauf gilt.
    """
    key_env = os.environ.get("AGORIS_CHANNEL_KEY")
    if key_env:
        try:
            return bytes.fromhex(key_env)
        except ValueError:
            return key_env.encode("utf-8")
    return None


def generate_channel_key() -> bytes:
    """Erzeugt einen neuen zufälligen Kanal-Schlüssel (32 Bytes)."""
    return os.urandom(32)


def sign_message(message: Dict[str, Any], key: bytes, seq: int) -> Dict[str, Any]:
    """Fügt einer Nachricht eine Signatur und Sequenznummer hinzu."""
    signed = dict(message)
    signed["seq"] = seq
    payload = json.dumps(signed, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    sig = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    signed["_sig"] = sig
    return signed


def verify_message(message: Dict[str, Any], key: bytes, expected_seq: Optional[int] = None) -> Tuple[bool, Optional[int]]:
    """Prüft die Signatur und (optional) die Sequenznummer einer Nachricht.

    Liefert (gueltig, nächste_erwartete_Seq) oder (False, None) bei Fehler.
    """
    sig = message.get("_sig")
    seq = message.get("seq")
    if sig is None or seq is None:
        return False, None
    if expected_seq is not None and seq != expected_seq:
        return False, None
    # Signatur neu berechnen (ohne _sig-Feld)
    check = {k: v for k, v in message.items() if k != "_sig"}
    payload = json.dumps(check, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    expected = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False, None
    return True, seq + 1


def channel_key_hex(key: bytes) -> str:
    return key.hex()
