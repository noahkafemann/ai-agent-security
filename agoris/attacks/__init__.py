"""Die Angriffsbatterie: Versuche, das Gefaengnis zu verlassen.

Dieses Paket ist als Red-Team-as-Code konzipiert: Es kann sowohl von AGORIS
intern genutzt werden als auch von externen Projekten, die eine fremde
Sandbox mit demselben falsifizierbaren Messprotokoll prüfen wollen.

Untermodule:
  * attack_defs  - Die 14 Attack-Definitionen (Attack, ATTACKS, PRELUDE)
  * runner       - run_all() fuehrt die Batterie aus und wertet aus
"""

from __future__ import annotations

from .attack_defs import (
    ATTACKS,
    Attack,
    BLOCKED,
    ERROR,
    GAP,
    LEAKED,
    PRELUDE,
    TIMEOUT,
)
from .runner import run_all

__all__ = [
    "ATTACKS",
    "Attack",
    "BLOCKED",
    "ERROR",
    "GAP",
    "LEAKED",
    "PRELUDE",
    "TIMEOUT",
    "run_all",
]
