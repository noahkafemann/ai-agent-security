"""Webhook-Benachrichtigungen für AGORIS.

Sendet Benachrichtigungen an Webhook-Endpunkte bei Sicherheitsereignissen:
* Honeypot-Treffer (möglicher Sandbox-Ausbruch)
* Anomalie-Detektion (verdächtiges Verhalten)
* Lauf abgeschlossen / fehlgeschlagen
* Policy-Verstöße

Andere Sandboxen haben keine Benachrichtigungssysteme. AGORIS informiert
sofort, wenn etwas passiert – auch wenn niemand den Terminal beobachtet.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class WebhookConfig:
    """Konfiguration für einen Webhook-Endpunkt."""
    url: str
    events: List[str] = field(default_factory=list)  # leer = alle
    secret: Optional[str] = None
    timeout: float = 5.0


class NotificationManager:
    """Verwaltet Webhook-Benachrichtigungen für Sicherheitsereignisse."""

    def __init__(self) -> None:
        self.webhooks: List[WebhookConfig] = []
        self._sent: List[Dict[str, Any]] = []

    def add_webhook(self, config: WebhookConfig) -> None:
        self.webhooks.append(config)

    def remove_webhook(self, url: str) -> None:
        self.webhooks = [w for w in self.webhooks if w.url != url]

    def _should_send(self, config: WebhookConfig, event: str) -> bool:
        if not config.events:
            return True
        return event in config.events

    def _sign(self, config: WebhookConfig, payload: bytes) -> str:
        if not config.secret:
            return ""
        import hmac
        import hashlib
        return hmac.new(
            config.secret.encode("utf-8"), payload, hashlib.sha256
        ).hexdigest()

    def send(
        self,
        event: str,
        data: Dict[str, Any],
        run_dir: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Sendet eine Benachrichtigung an alle passenden Webhooks."""
        payload = {
            "event": event,
            "timestamp": data.get("timestamp", 0),
            "run_dir": run_dir,
            "data": data,
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        results: List[Dict[str, Any]] = []
        for config in self.webhooks:
            if not self._should_send(config, event):
                continue
            sig = self._sign(config, body)
            headers = {
                "Content-Type": "application/json",
                "X-Agoris-Event": event,
            }
            if sig:
                headers["X-Agoris-Signature"] = f"sha256={sig}"

            req = urllib.request.Request(
                config.url, data=body, headers=headers, method="POST"
            )
            try:
                with urllib.request.urlopen(req, timeout=config.timeout) as resp:
                    results.append({
                        "url": config.url,
                        "status": resp.status,
                        "ok": True,
                    })
            except Exception as exc:
                results.append({
                    "url": config.url,
                    "status": 0,
                    "ok": False,
                    "error": str(exc),
                })

        self._sent.append({
            "event": event,
            "timestamp": time.time(),
            "results": results,
        })
        return results

    def report(self) -> Dict[str, Any]:
        return {
            "webhooks": [w.url for w in self.webhooks],
            "sent_count": len(self._sent),
            "sent": self._sent[-10:],  # letzte 10
        }


# ------------------------------------------------------------------ CLI-Helfer

def cmd_notify_test(args) -> int:
    """Sendet eine Test-Benachrichtigung an alle konfigurierten Webhooks."""
    nm = NotificationManager()
    # Webhooks aus Konfiguration laden (wenn vorhanden)
    config_path = args.config or "agoris/notifications.json"
    if os.path.exists(config_path):
        with open(config_path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        for w in cfg.get("webhooks", []):
            nm.add_webhook(WebhookConfig(
                url=w["url"],
                events=w.get("events", []),
                secret=w.get("secret"),
                timeout=w.get("timeout", 5.0),
            ))

    results = nm.send(
        event="test",
        data={"message": "AGORIS Webhook-Test"},
        run_dir=args.run_dir,
    )
    print(json.dumps(results, indent=2, ensure_ascii=False))
    return 0 if all(r["ok"] for r in results) else 1


import os  # noqa: E402


def build_notification_subparser(sub) -> None:
    nt = sub.add_parser("notify", help="Webhook-Benachrichtigungen testen und verwalten")
    nt.add_argument("--config", help="Pfad zur notifications.json")
    nt.add_argument("--run-dir", default="runs", help="Laufverzeichnis")
    nt.set_defaults(func=cmd_notify_test)
