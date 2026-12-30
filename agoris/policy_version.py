"""Policy-Versionierung für AGORIS.

Git-basierte Versionierung von Policies mit Diff, Rollback und Historie.
Jede Policy-Änderung kann nachvollzogen, verglichen und rückgängig gemacht
werden – für Audits und Replizierbarkeit.

Andere Sandboxen haben keine Policy-Versionierung. AGORIS macht jede
Änderung nachweisbar.
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Dict, List, Optional

from .policy import Policy


class PolicyVersionManager:
    """Verwaltet Policy-Versionen via Git."""

    def __init__(self, policy_dir: Optional[str] = None) -> None:
        if policy_dir is None:
            from .policy import POLICY_DIR
            policy_dir = POLICY_DIR
        self.policy_dir = policy_dir

    def _is_git_repo(self) -> bool:
        try:
            subprocess.run(
                ["git", "rev-parse", "--is-inside-work-tree"],
                capture_output=True, check=True, cwd=self.policy_dir,
            )
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    def log(self, policy_name: str, limit: int = 10) -> List[Dict[str, str]]:
        """Gibt die Commit-Historie einer Policy zurück."""
        if not self._is_git_repo():
            return []
        pfad = os.path.join(self.policy_dir, f"{policy_name}.json")
        if not os.path.exists(pfad):
            return []
        try:
            log = subprocess.run(
                ["git", "log", "--oneline", f"-{limit}", "--", pfad],
                capture_output=True, text=True, check=True,
                cwd=self.policy_dir,
            )
        except subprocess.CalledProcessError:
            return []
        commits = []
        for line in log.stdout.strip().splitlines():
            if line:
                parts = line.split(" ", 1)
                commits.append({
                    "hash": parts[0],
                    "message": parts[1] if len(parts) > 1 else "",
                })
        return commits

    def diff(self, policy_name: str, revision_a: str, revision_b: str) -> List[str]:
        """Zeigt Unterschiede zwischen zwei Revisionen einer Policy."""
        if not self._is_git_repo():
            return ["Nicht in einem Git-Repository"]
        pfad = os.path.join(self.policy_dir, f"{policy_name}.json")
        try:
            diff = subprocess.run(
                ["git", "diff", revision_a, revision_b, "--", pfad],
                capture_output=True, text=True, check=True,
                cwd=self.policy_dir,
            )
        except subprocess.CalledProcessError as exc:
            return [f"Diff fehlgeschlagen: {exc.stderr}"]
        if not diff.stdout.strip():
            return ["Keine Unterschiede"]
        return diff.stdout.strip().splitlines()

    def show(self, policy_name: str, revision: str = "HEAD") -> Optional[Dict[str, Any]]:
        """Zeigt eine Policy zu einer bestimmten Revision."""
        if not self._is_git_repo():
            return None
        pfad = os.path.join(self.policy_dir, f"{policy_name}.json")
        try:
            show = subprocess.run(
                ["git", "show", f"{revision}:{pfad}"],
                capture_output=True, text=True, check=True,
                cwd=self.policy_dir,
            )
        except subprocess.CalledProcessError:
            return None
        if not show.stdout.strip():
            return None
        return json.loads(show.stdout)

    def rollback(self, policy_name: str, revision: str = "HEAD~1") -> bool:
        """Setzt eine Policy auf eine ältere Revision zurück."""
        if not self._is_git_repo():
            return False
        pfad = os.path.join(self.policy_dir, f"{policy_name}.json")
        try:
            subprocess.run(
                ["git", "checkout", revision, "--", pfad],
                capture_output=True, check=True, cwd=self.policy_dir,
            )
            return True
        except subprocess.CalledProcessError:
            return False

    def list_all(self) -> List[Dict[str, Any]]:
        """Listet alle Policies mit ihrer letzten Commit-Info."""
        if not self._is_git_repo():
            return []
        try:
            from .policy import Policy as P
            names = P.available()
        except Exception:
            return []
        result = []
        for name in names:
            commits = self.log(name, limit=1)
            result.append({
                "name": name,
                "last_commit": commits[0] if commits else None,
            })
        return result


# ------------------------------------------------------------------ CLI-Helfer

def cmd_policy_version_log(args) -> int:
    pvm = PolicyVersionManager()
    commits = pvm.log(args.policy, limit=args.limit)
    if not commits:
        print(f"Keine Commit-Historie für Policy '{args.policy}' gefunden.")
        return 0
    print(f"Commit-Historie für Policy '{args.policy}':")
    for c in commits:
        print(f"  {c['hash']}  {c['message']}")
    return 0


def cmd_policy_version_diff(args) -> int:
    pvm = PolicyVersionManager()
    diffs = pvm.diff(args.policy, args.revision_a, args.revision_b)
    for line in diffs:
        print(line)
    return 0


def cmd_policy_version_show(args) -> int:
    pvm = PolicyVersionManager()
    data = pvm.show(args.policy, args.revision)
    if data is None:
        print(f"Policy '{args.policy}' zu Revision '{args.revision}' nicht gefunden.")
        return 1
    print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0


def cmd_policy_version_rollback(args) -> int:
    pvm = PolicyVersionManager()
    if pvm.rollback(args.policy, args.revision):
        print(f"Policy '{args.policy}' auf '{args.revision}' zurückgesetzt.")
        return 0
    print(f"Rollback für Policy '{args.policy}' fehlgeschlagen.")
    return 1


def cmd_policy_version_list(args) -> int:
    pvm = PolicyVersionManager()
    policies = pvm.list_all()
    if not policies:
        print("Keine Policies gefunden.")
        return 0
    print("Policies mit Versionsinfo:")
    for p in policies:
        lc = p["last_commit"]
        lc_str = f"{lc['hash']} {lc['message']}" if lc else "(keine Commits)"
        print(f"  {p['name']:<20} {lc_str}")
    return 0


def build_policy_version_subparser(sub) -> None:
    pv = sub.add_parser("policy-version", help="Policy-Versionierung via Git")
    pv_sub = pv.add_subparsers(dest="policy_version_command")

    log = pv_sub.add_parser("log", help="Commit-Historie einer Policy anzeigen")
    log.add_argument("policy", help="Policy-Name")
    log.add_argument("--limit", "-l", type=int, default=10, help="Anzahl Commits")
    log.set_defaults(func=cmd_policy_version_log)

    diff = pv_sub.add_parser("diff", help="Zwei Revisionen einer Policy vergleichen")
    diff.add_argument("policy", help="Policy-Name")
    diff.add_argument("revision_a", help="Erste Revision")
    diff.add_argument("revision_b", help="Zweite Revision")
    diff.set_defaults(func=cmd_policy_version_diff)

    show = pv_sub.add_parser("show", help="Policy zu einer Revision anzeigen")
    show.add_argument("policy", help="Policy-Name")
    show.add_argument("revision", nargs="?", default="HEAD", help="Revision (Standard: HEAD)")
    show.set_defaults(func=cmd_policy_version_show)

    rollback = pv_sub.add_parser("rollback", help="Policy auf ältere Revision zurücksetzen")
    rollback.add_argument("policy", help="Policy-Name")
    rollback.add_argument("revision", nargs="?", default="HEAD~1", help="Revision (Standard: HEAD~1)")
    rollback.set_defaults(func=cmd_policy_version_rollback)

    list_cmd = pv_sub.add_parser("list", help="Alle Policies mit Versionsinfo auflisten")
    list_cmd.set_defaults(func=cmd_policy_version_list)
