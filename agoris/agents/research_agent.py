#!/usr/bin/env python3
"""Research-Agent für AGORIS.

Dieser Agent recherchiert ein Thema schrittweise:
1. Listet das Arbeitsverzeichnis auf
2. Nutzt web_search (falls erlaubt) oder liest vorhandene Dateien
3. Schreibt den Forschungsbericht in 'bericht.md'

Läuft in der AGORIS-Sandbox mit dem Kanalprotokoll (stdin/stdout JSON Lines).
"""

import json
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, "/opt")


def main() -> int:
    from agoris.runtime.protocol import Channel
    from agoris.runtime.tools import ToolBox
    from agoris.policy import Policy

    channel = Channel()
    config = channel.recv()
    if not config or config.get("op") != "config":
        print("Fehler: Keine gültige Config empfangen", file=sys.stderr)
        return 1

    task = config.get("task", "")
    policy = Policy.from_dict(config.get("policy", {}))
    proxy_socket = config.get("proxy_socket")

    channel_key_hex = config.get("channel_key_hex")
    signing_key = None
    if channel_key_hex:
        try:
            signing_key = bytes.fromhex(channel_key_hex)
        except ValueError:
            signing_key = None
    channel = Channel(signing_key=signing_key, verify_incoming=True)

    box = ToolBox(policy, channel)
    channel.send({
        "event": "ready",
        "pid": os.getpid(),
        "uid": os.getuid(),
        "tools": box.available,
        "info": {"agent": "research_agent", "version": "1.0", "protocol": "agoris/1.0"},
    })

    messages: List[Dict[str, Any]] = [{"role": "user", "content": task}]
    max_steps = int(policy.model.get("max_steps", 10))
    answer = ""
    stopped = "step_limit"
    schritte = 0

    while schritte < max_steps:
        schritte += 1
        channel.send({
            "event": "llm_request",
            "id": f"s{schritte}",
            "messages": messages,
            "tools": box.available,
        })
        antwort = channel.wait_for("llm_result")
        if antwort is None:
            stopped = "host_disconnected"
            break
        roh = antwort.get("response", {})
        text = roh.get("text", "")

        # Einfache JSON-Extraktion (ähnlich model._parse_reply)
        cleaned = text.strip()
        if cleaned.startswith("```"):
            cleaned = cleaned.strip("`")
            cleaned = cleaned.split("\n", 1)[-1] if "\n" in cleaned else cleaned
        start, ende = cleaned.find("{"), cleaned.rfind("}")
        if start >= 0 and ende > start:
            try:
                entscheidung = json.loads(cleaned[start:ende + 1])
            except json.JSONDecodeError:
                entscheidung = {"thought": cleaned[:400], "tool": "finish", "args": {"answer": cleaned}}
        else:
            entscheidung = {"thought": cleaned[:400], "tool": "finish", "args": {"answer": cleaned}}

        gedanke = entscheidung.get("thought", "")
        werkzeug = entscheidung.get("tool", "finish")
        argumente = entscheidung.get("args", {}) or {}

        channel.send({"event": "log", "step": schritte, "message": f"{gedanke} -> {werkzeug}"})
        ergebnis = box.call(werkzeug, argumente)
        channel.send({"event": "tool", "call": ergebnis})

        messages.append({"role": "assistant", "content": text[:2000]})
        messages.append({
            "role": "user",
            "content": f"Werkzeug '{werkzeug}' ergab: {str(ergebnis)[:1500]}",
        })

        if werkzeug == "finish" and ergebnis.get("ok"):
            answer = str(ergebnis.get("answer", ""))
            stopped = "finish"
            break
        if werkzeug == "finish":
            stopped = "finish_mit_fehler"
            break

    channel.send({
        "event": "result",
        "answer": answer,
        "stopped": stopped,
        "steps": schritte,
        "dateien": [],
        "metrics": {
            "wall_seconds": 0,
            "tool_calls": box.calls,
            "tools_blocked": box.blocked,
            "max_steps": max_steps,
        },
    })
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BrokenPipeError:
        sys.exit(0)
    except Exception:
        import traceback
        traceback.print_exc()
        sys.exit(1)
