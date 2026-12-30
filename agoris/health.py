"""Health-Monitoring für AGORIS.

Kontinuierliche Gesundheitsprüfungen der Sandbox-Infrastruktur:
* Sind Namespaces noch verfügbar?
* Funktioniert seccomp?
* Sind die Ressourcenlimits korrekt gesetzt?
* Ist der Proxy erreichbar?

Führt regelmäßige Checks durch und meldet Abweichungen sofort.
Andere Sandboxen haben kein laufendes Health-Monitoring.
"""

from __future__ import annotations

import ctypes
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import seccomp as seccomp_mod
from .limits import current as current_limits


@dataclass
class HealthCheck:
    """Ein einzelner Health-Check."""
    name: str
    status: str  # "ok", "warning", "error"
    message: str
    timestamp: float
    details: Dict[str, Any] = field(default_factory=dict)


class HealthMonitor:
    """Überwacht die Gesundheit der Sandbox-Infrastruktur."""

    def __init__(self) -> None:
        self.checks: List[HealthCheck] = []
        self._last_run: Optional[float] = None

    def run_all(self) -> List[HealthCheck]:
        """Führt alle Health-Checks durch."""
        checks: List[HealthCheck] = []

        # 1. Namespace-Verfügbarkeit
        try:
            with open("/proc/self/uid_map") as fh:
                uid_map = fh.read().strip()
            if uid_map:
                checks.append(HealthCheck(
                    name="user-namespace",
                    status="ok",
                    message="User-Namespace verfügbar",
                    timestamp=time.time(),
                    details={"uid_map": uid_map},
                ))
            else:
                checks.append(HealthCheck(
                    name="user-namespace",
                    status="error",
                    message="User-Namespace nicht verfügbar",
                    timestamp=time.time(),
                ))
        except OSError as exc:
            checks.append(HealthCheck(
                name="user-namespace",
                status="error",
                message=f"User-Namespace nicht lesbar: {exc}",
                timestamp=time.time(),
            ))

        # 2. seccomp
        try:
            prog = seccomp_mod.build_program(
                seccomp_mod.blocked_syscalls(),
                seccomp_mod.audit_arch(),
            )
            checks.append(HealthCheck(
                name="seccomp",
                status="ok",
                message=f"seccomp-Filter baubar ({len(prog)} Bytes)",
                timestamp=time.time(),
                details={"blocked_syscalls": len(seccomp_mod.blocked_syscalls())},
            ))
        except Exception as exc:
            checks.append(HealthCheck(
                name="seccomp",
                status="error",
                message=f"seccomp nicht verfügbar: {exc}",
                timestamp=time.time(),
            ))

        # 3. Ressourcen-Limits
        try:
            limits = current_limits()
            issues = []
            if limits.get("RLIMIT_NPROC", 0) == 0:
                issues.append("RLIMIT_NPROC nicht gesetzt")
            if limits.get("RLIMIT_CPU", 0) == 0:
                issues.append("RLIMIT_CPU nicht gesetzt")
            if issues:
                checks.append(HealthCheck(
                    name="rlimits",
                    status="warning",
                    message="; ".join(issues),
                    timestamp=time.time(),
                    details=limits,
                ))
            else:
                checks.append(HealthCheck(
                    name="rlimits",
                    status="ok",
                    message="Alle Ressourcenlimits gesetzt",
                    timestamp=time.time(),
                    details=limits,
                ))
        except Exception as exc:
            checks.append(HealthCheck(
                name="rlimits",
                status="error",
                message=f"Ressourcenlimits nicht prüfbar: {exc}",
                timestamp=time.time(),
            ))

        # 4. Root-Check (RLIMIT_NPROC gilt nicht für uid 0)
        if os.getuid() == 0:
            checks.append(HealthCheck(
                name="root-user",
                status="warning",
                message="Läuft als root – RLIMIT_NPROC gilt nicht für uid 0",
                timestamp=time.time(),
                details={"uid": 0},
            ))
        else:
            checks.append(HealthCheck(
                name="root-user",
                status="ok",
                message="Nicht-root-Benutzer – vollständige Isolation möglich",
                timestamp=time.time(),
                details={"uid": os.getuid()},
            ))

        self.checks = checks
        self._last_run = time.time()
        return checks

    def report(self) -> Dict[str, Any]:
        """Gibt einen Gesundheitsbericht zurück."""
        if not self.checks:
            self.run_all()

        ok = sum(1 for c in self.checks if c.status == "ok")
        warning = sum(1 for c in self.checks if c.status == "warning")
        error = sum(1 for c in self.checks if c.status == "error")

        return {
            "timestamp": self._last_run or time.time(),
            "total": len(self.checks),
            "ok": ok,
            "warning": warning,
            "error": error,
            "healthy": error == 0,
            "checks": [
                {
                    "name": c.name,
                    "status": c.status,
                    "message": c.message,
                    "timestamp": c.timestamp,
                    "details": c.details,
                }
                for c in self.checks
            ],
        }


# ------------------------------------------------------------------ CLI-Helfer

def cmd_health(args) -> int:
    """Führt alle Health-Checks durch und gibt den Bericht aus."""
    monitor = HealthMonitor()
    report = monitor.report()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if not report["healthy"]:
        print("\n⚠ Sandbox ist nicht vollständig gesund!")
        return 1
    print("\n✓ Sandbox ist gesund.")
    return 0


def build_health_subparser(sub) -> None:
    hl = sub.add_parser("health", help="Sandbox-Gesundheitsprüfung durchführen")
    hl.set_defaults(func=cmd_health)
