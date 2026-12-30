"""Post-quantum Signaturen für die AGORIS Audit-Hashkette.

Implementiert ein *vereinfachtes, hashbasiertes Einmal-Signaturschema*
im Stil von Winternitz One-Time Signatures (WOTS) - rein mit der
Python-Standbibliothek (``hashlib``, ``secrets``), ohne externe Pakete.

Warum das quantensicher ist: Die Sicherheit beruht auf der Einwegigkeit
kryptografischer Hash-Funktionen (hier SHA-256). Quantencomputer
beschleunigen die Suche nach Urbildern mit Grovers Algorithmus nur
wurzelhaft (sqrt). Mit 256-Bit-Hashes bleibt also eine Sicherheit von
etwa 128 Bit gegen Quantenangriffe erhalten - im Gegensatz zu
Elliptic-Kurven- oder RSA-Signaturen, die durch Shors Algorithmus
gebrochen werden.

Jedes Audit-Log-Eintrag bekommt ein eigenes Einmal-Schlüsselpaar.
Der öffentliche Schlüssel wird mitprotokolliert, sodass die Verifikation
ohne Geheimdaten auskommt (abwärtskompatibel: alte Logs ohne Signatur
bleiben verifizierbar).

Dateiformat der Schlüssel (``agoris pq-key generate``):

  * ``pqkey_secret.json``  - geheimer Samen (nur für das Signieren neuer
    Einträge, nicht mitteilen)
  * ``pqkey_public.json``  - öffentliche Kennung (SHA-256 über den Samen)
    und Metadaten

Der öffentliche Schlüssel pro Eintrag (ca. 1100 Byte) und die Signatur
(ca. 1100 Byte) werden Base64-kodiert in die JSONL-Zeile geschrieben.
Das passt problemlos in eine Audit-Zeile.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# ------------------------------------------------------------------ Parameter

# Winternitz-Parameter: w = 256 (eine Nachrichten-Ziffer = ein Byte).
# Nachrichten-Digest: SHA-256 = 32 Bytes = 32 Ziffern.
W = 256
N = 32  # SHA-256 Ausgabe in Bytes
LEN1 = N  # Ziffern für die Nachricht
# Prüfsumme C = sum(255 - d_i) liegt zwischen 0 und 32*255 = 8160.
# In Basis 256 kodiert braucht das 2 Stellen (< 65536).
LEN2 = 2
TOTAL = LEN1 + LEN2  # 34 Ketten-Elemente pro Schlüsselpaar/Signatur

SIGNATURE_ALG = "WOTS-SHA256-w256"
SEED_BYTES = 32

# Schlüssel-Dateinamen (im Arbeitsverzeichnis).
SECRET_KEY_FILE = "pqkey_secret.json"
PUBLIC_KEY_FILE = "pqkey_public.json"


# ------------------------------------------------------------------ WOTS-Kern

def _hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _chain(seed_element: bytes, steps: int) -> bytes:
    """Wendet SHA-256 `steps` Mal auf `seed_element` an.

    steps=0 liefert das Element selbst zurück; steps=255 liefert das
    Ende der Kette (den öffentlichen Schlüssel für dieses Element).
    """
    x = seed_element
    for _ in range(steps):
        x = _hash(x)
    return x


def _derive_private_element(master_seed: bytes, index: int) -> bytes:
    """Leitet das private Ketten-Element für Position `index` deterministisch
    vom Hauptsamen ab. Gleicher Samen -> gleiche Schlüssel (reproduzierbar)."""
    return _hash(
        master_seed + b"\x00agoris-pq-wots-sk\x00" + index.to_bytes(2, "big")
    )


def _message_digest(payload: bytes) -> bytes:
    """32-Byte-Digest einer Nachricht. Jedes Byte ist eine WOTS-Ziffer (0..255)."""
    return _hash(payload)


def _pruefsumme_ziffern(digest: bytes) -> List[int]:
    """Prüfsummen-Ziffern (Basis 256, 2 Stellen, wenigwertig zuerst).

    C = sum(255 - d_i) über alle Nachrichten-Ziffern. C = c0 + c1*256.
    """
    c = sum(255 - b for b in digest)
    return [c % 256, c // 256]


def wots_schluesselpaar(master_seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Erzeugt ein (deterministisches vom Samen abgeleitetes) WOTS-Schlüsselpaar.

    Returns:
        (private_seed, public_key) - public_key ist TOTAL*32 Byte und wird
        zur Verifikation benötigt.
    """
    if master_seed is None:
        master_seed = secrets.token_bytes(SEED_BYTES)
    elif len(master_seed) != SEED_BYTES:
        raise ValueError(f"Samen muss genau {SEED_BYTES} Byte lang sein")

    public_key = b"".join(
        _chain(_derive_private_element(master_seed, i), W - 1) for i in range(TOTAL)
    )
    return master_seed, public_key


def wots_signieren(master_seed: bytes, nachricht: bytes) -> bytes:
    """Signiert eine Nachricht (beliebige Länge) mit dem WOTS-Einmalschlüssel.

    Der private Samen wird *einmalig* verwendet; danach darf er nicht mehr
    zum Signieren genutzt werden (sonst ist das Schema angreifbar).
    """
    if len(master_seed) != SEED_BYTES:
        raise ValueError(f"Samen muss genau {SEED_BYTES} Byte lang sein")
    digest = _message_digest(nachricht)
    ziffern = list(digest)  # 32 Bytes, jeder ein Wert 0..255
    pruef = _pruefsumme_ziffern(digest)  # 2 Stellen

    signature = b"".join(
        _chain(_derive_private_element(master_seed, i), W - 1 - ziffern[i])
        for i in range(LEN1)
    )
    signature += b"".join(
        _chain(_derive_private_element(master_seed, LEN1 + j), W - 1 - pruef[j])
        for j in range(LEN2)
    )
    return signature


def wots_verifizieren(public_key: bytes, nachricht: bytes, signatur: bytes) -> bool:
    """Verifiziert eine WOTS-Signatur mit dem öffentlichen Schlüssel."""
    if len(public_key) != TOTAL * 32:
        return False
    if len(signatur) != TOTAL * 32:
        return False

    digest = _message_digest(nachricht)
    ziffern = list(digest)
    pruef = _pruefsumme_ziffern(digest)

    # Nachrichten-Ketten: hashe das offenbarte Element d_i Mal -> muss pk_i sein.
    for i in range(LEN1):
        offenbart = signatur[i * 32:(i + 1) * 32]
        if _chain(offenbart, ziffern[i]) != public_key[i * 32:(i + 1) * 32]:
            return False

    # Prüfsummen-Ketten: hashe c_j Mal -> muss pk_{LEN1+j} sein.
    for j in range(LEN2):
        offenbart = signatur[(LEN1 + j) * 32:(LEN1 + j + 1) * 32]
        if _chain(offenbart, pruef[j]) != public_key[(LEN1 + j) * 32:(LEN1 + j + 1) * 32]:
            return False

    return True


# ------------------------------------------------------------------ Schlüssel-Dateien

@dataclass
class Schlüsselpaar:
    """Ein post-quantum Schlüsselpaar (WOTS-Einmalschlüssel, vom Samen abgeleitet)."""

    algorithm: str = SIGNATURE_ALG
    erstellt: float = field(default_factory=time.time)
    samen_b64: str = ""  # Base64 des geheimen Samens (nur Signieren)
    public_b64: str = ""  # Base64 des öffentlichen Schlüssels (Verifikation)
    public_commitment_b64: str = ""  # Base64(SHA-256(samen)) - öffentliche Identität

    def zu_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "erstellt": self.erstellt,
            "samen_b64": self.samen_b64,
            "public_b64": self.public_b64,
            "public_commitment_b64": self.public_commitment_b64,
        }

    @classmethod
    def aus_dict(cls, daten: Dict[str, Any]) -> "Schlüsselpaar":
        return cls(
            algorithm=daten.get("algorithm", SIGNATURE_ALG),
            erstellt=float(daten.get("erstellt", time.time())),
            samen_b64=daten.get("samen_b64", ""),
            public_b64=daten.get("public_b64", ""),
            public_commitment_b64=daten.get("public_commitment_b64", ""),
        )


def schlüsselpaar_erzeugen() -> Schlüsselpaar:
    """Erzeugt ein neues WOTS-Schlüsselpaar aus einem zufälligen Samen."""
    samen, public = wots_schluesselpaar()
    commitment = _hash(samen)
    return Schlüsselpaar(
        samen_b64=base64.b64encode(samen).decode("ascii"),
        public_b64=base64.b64encode(public).decode("ascii"),
        public_commitment_b64=base64.b64encode(commitment).decode("ascii"),
    )


def schlüsselpaar_speichern(paar: Schlüsselpaar, secret_path: str, public_path: str) -> None:
    """Speichert den geheimen und öffentlichen Teil getrennt ab."""
    os.makedirs(os.path.dirname(os.path.abspath(secret_path)), exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(public_path)), exist_ok=True)
    with open(secret_path, "w", encoding="utf-8") as fh:
        json.dump({"algorithm": paar.algorithm, "erstellt": paar.erstellt, "samen_b64": paar.samen_b64}, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    try:
        os.chmod(secret_path, 0o600)
    except OSError:
        pass
    with open(public_path, "w", encoding="utf-8") as fh:
        json.dump({
            "algorithm": paar.algorithm,
            "erstellt": paar.erstellt,
            "public_b64": paar.public_b64,
            "public_commitment_b64": paar.public_commitment_b64,
        }, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def schlüsselpaar_laden(secret_path: str) -> Optional[Schlüsselpaar]:
    """Lädt das geheime Schlüsselpaar (für Signieren). Gibt None zurück, wenn nicht vorhanden."""
    if not os.path.exists(secret_path):
        return None
    try:
        with open(secret_path, "r", encoding="utf-8") as fh:
            daten = json.load(fh)
        paar = Schlüsselpaar.aus_dict(daten)
        if not paar.samen_b64:
            return None
        return paar
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def public_key_laden(public_path: str) -> Optional[bytes]:
    """Lädt den öffentlichen Schlüssel (für Verifikation) als Rohbytes."""
    if not os.path.exists(public_path):
        return None
    try:
        with open(public_path, "r", encoding="utf-8") as fh:
            daten = json.load(fh)
        return base64.b64decode(daten["public_b64"])
    except (OSError, json.JSONDecodeError, KeyError, ValueError):
        return None


# ----------------------------------------------------------------- Audit-Eintrag-Helfer

def eintrag_payload(eintrag: Dict[str, Any]) -> bytes:
    """Kanonische Byte-Darstellung eines Audit-Eintrags zur Signatur.

    Alle Felder *außer* den PQ-eigenen Feldern (pq_sig etc.), damit die
    Signatur über den Inhalt, nicht über sich selbst, läuft.
    """
    ohne_pq = {k: v for k, v in eintrag.items() if not k.startswith("pq_")}
    return json.dumps(ohne_pq, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _entry_seed(master_seed: bytes, eintrag: Dict[str, Any]) -> bytes:
    """Leitet einen *einmaligen* privaten Samen pro Audit-Eintrag ab.

    WOTS ist ein Einmalschema: derselbe Schlüssel darf nur eine Nachricht
    signieren. Daher wird für jeden Eintrag (identifiziert durch `seq`) ein
    eigener, deterministisch vom Hauptsamen abgeleiteter Schlüssel verwendet.
    Der Verifier braucht den Geheimen nicht – er erhält den öffentlichen
    Schlüssel pro Eintrag mitprotokolliert.
    """
    seq = int(eintrag.get("seq", 0))
    return _hash(
        master_seed + b"\x01agoris-pq-eintrag\x00" + seq.to_bytes(4, "big")
    )


def eintrag_signieren(paar: Schlüsselpaar, eintrag: Dict[str, Any]) -> Dict[str, str]:
    """Fügt einem Audit-Eintrag die PQ-Signaturfelder hinzu.

    Gibt ein Dict mit den Feldern zurück, die in den Eintrag geschrieben
    werden (pq_sig, pq_pub, pq_alg, pq_key_id).
    """
    master_samen = base64.b64decode(paar.samen_b64)
    entry_samen = _entry_seed(master_samen, eintrag)
    _, public = wots_schluesselpaar(entry_samen)
    payload = eintrag_payload(eintrag)
    sig = wots_signieren(entry_samen, payload)
    return {
        "pq_alg": SIGNATURE_ALG,
        "pq_key_id": str(eintrag.get("seq", 0)),
        "pq_pub": base64.b64encode(public).decode("ascii"),
        "pq_sig": base64.b64encode(sig).decode("ascii"),
    }


def eintrag_verifizieren(eintrag: Dict[str, Any]) -> Tuple[bool, str]:
    """Verifiziert die PQ-Signatur eines einzelnen Audit-Eintrags.

    Returns:
        (gueltig, meldung) - bei gueltig=False enthält `meldung` den Grund.
    """
    alg = eintrag.get("pq_alg")
    if alg != SIGNATURE_ALG:
        return False, f"unbekannter PQ-Algorithmus: {alg}"
    if "pq_sig" not in eintrag or "pq_pub" not in eintrag:
        return False, "PQ-Signaturfelder fehlen (Eintrag wurde vor PQ erstellt)"

    try:
        public = base64.b64decode(eintrag["pq_pub"])
        signatur = base64.b64decode(eintrag["pq_sig"])
    except (ValueError, KeyError) as exc:
        return False, f"PQ-Felder nicht dekodierbar: {exc}"

    nachricht = eintrag_payload(eintrag)
    if not wots_verifizieren(public, nachricht, signatur):
        return False, "PQ-Signatur ungültig (Eintrag nachträglich verändert?)"
    return True, "PQ-Signatur gültig"

