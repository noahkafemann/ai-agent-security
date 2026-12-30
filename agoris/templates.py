"""Sandbox-Templates für AGORIS.

Wiederverwendbare, teilbare Sandbox-Konfigurationen. Ein Template ist ein
benanntes Set aus Policy + Honeypots + Profiling-Einstellungen, das
mit einem Befehl angewendet werden kann.

Andere Sandboxen haben keine Template-Systeme. AGORIS-Templates lassen
sich als JSON speichern, versionieren und zwischen Projekten teilen.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .policy import Policy


@dataclass
class SandboxTemplate:
    """Ein wiederverwendbares Sandbox-Template."""
    name: str
    description: str
    policy: Dict[str, Any]
    honeypots: List[Dict[str, Any]] = field(default_factory=list)
    profiling: bool = True
    anomaly_detection: bool = True
    tags: List[str] = field(default_factory=list)
    version: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "policy": self.policy,
            "honeypots": self.honeypots,
            "profiling": self.profiling,
            "anomaly_detection": self.anomaly_detection,
            "tags": self.tags,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SandboxTemplate":
        return cls(
            name=data["name"],
            description=data.get("description", ""),
            policy=data["policy"],
            honeypots=data.get("honeypots", []),
            profiling=data.get("profiling", True),
            anomaly_detection=data.get("anomaly_detection", True),
            tags=data.get("tags", []),
            version=data.get("version", 1),
        )


class TemplateManager:
    """Verwaltet Sandbox-Templates."""

    def __init__(self, template_dir: str = "agoris/templates") -> None:
        self.template_dir = template_dir
        os.makedirs(template_dir, exist_ok=True)

    def list_templates(self) -> List[str]:
        if not os.path.isdir(self.template_dir):
            return []
        return sorted(
            f[:-5] for f in os.listdir(self.template_dir) if f.endswith(".json")
        )

    def load(self, name: str) -> SandboxTemplate:
        path = os.path.join(self.template_dir, f"{name}.json")
        if not os.path.exists(path):
            raise FileNotFoundError(f"Template '{name}' nicht gefunden ({path})")
        with open(path, "r", encoding="utf-8") as fh:
            return SandboxTemplate.from_dict(json.load(fh))

    def save(self, template: SandboxTemplate) -> None:
        path = os.path.join(self.template_dir, f"{template.name}.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(template.to_dict(), fh, indent=2, ensure_ascii=False)

    def delete(self, name: str) -> None:
        path = os.path.join(self.template_dir, f"{name}.json")
        if os.path.exists(path):
            os.unlink(path)

    def apply_to_policy(self, template: SandboxTemplate, base_policy: Policy) -> Policy:
        """Wendet ein Template auf eine Basis-Policy an."""
        from .policy import Policy as P
        merged = dict(base_policy.raw)
        merged.update(template.policy)
        return P.from_dict(merged, source=f"template:{template.name}")


# ------------------------------------------------------------------ CLI-Helfer

def cmd_template_list(args) -> int:
    tm = TemplateManager()
    templates = tm.list_templates()
    if not templates:
        print("Keine Templates gefunden.")
        return 0
    print("Verfügbare Templates:")
    for name in templates:
        try:
            t = tm.load(name)
            print(f"  {name:<20} v{t.version}  {t.description}")
        except Exception as e:
            print(f"  {name:<20} (Fehler: {e})")
    return 0


def cmd_template_show(args) -> int:
    tm = TemplateManager()
    t = tm.load(args.name)
    print(json.dumps(t.to_dict(), indent=2, ensure_ascii=False))
    return 0


def cmd_template_save(args) -> int:
    tm = TemplateManager()
    from .policy import Policy
    policy = Policy.load(args.policy)
    t = SandboxTemplate(
        name=args.name,
        description=args.description or "",
        policy=policy.raw,
        tags=args.tags.split(",") if args.tags else [],
    )
    tm.save(t)
    print(f"Template '{args.name}' gespeichert.")
    return 0


def cmd_template_apply(args) -> int:
    tm = TemplateManager()
    template = tm.load(args.template)
    from .policy import Policy
    base = Policy.load(args.base_policy)
    merged = tm.apply_to_policy(template, base)
    print(json.dumps(merged.summary(), indent=2, ensure_ascii=False))
    return 0


def build_template_subparser(sub) -> None:
    tp = sub.add_parser("template", help="Sandbox-Templates verwalten")
    tp_sub = tp.add_subparsers(dest="template_command")

    ls = tp_sub.add_parser("list", help="Verfügbare Templates auflisten")
    ls.set_defaults(func=cmd_template_list)

    show = tp_sub.add_parser("show", help="Template anzeigen")
    show.add_argument("name", help="Template-Name")
    show.set_defaults(func=cmd_template_show)

    save = tp_sub.add_parser("save", help="Aktuelle Policy als Template speichern")
    save.add_argument("name", help="Template-Name")
    save.add_argument("policy", help="Basis-Policy")
    save.add_argument("--description", "-d", default="", help="Beschreibung")
    save.add_argument("--tags", "-t", default="", help="Tags, kommagetrennt")
    save.set_defaults(func=cmd_template_save)

    apply = tp_sub.add_parser("apply", help="Template auf Policy anwenden")
    apply.add_argument("template", help="Template-Name")
    apply.add_argument("base_policy", help="Basis-Policy")
    apply.set_defaults(func=cmd_template_apply)
