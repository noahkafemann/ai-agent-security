#!/usr/bin/env python3
"""Menü-Skript für AGORIS.

Dieses Skript präsentiert ein visuell aufgewertetes Menü, um verschiedene
AGORIS-Funktionen auszuführen. Es ermöglicht zudem das Ausführen einer
benutzerdefinierten Python-Datei als Agenten in der Sandbox.

Designziele:
* Klare visuelle Gruppen (Sicherheit, Agenten, Prüfung, Werkzeuge)
* Einprägsame Banner und Trenner
* Statusanzeige (z. B. aktueller Autotune-Härtegrad)
* Robuste Eingabe (EOF-safe)
"""

import os
import sys

# Sicherstellen, dass wir das AGORIS-Modul importieren können
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agoris import cli
from agoris.cli import BANNER
from agoris.policy import Policy
from agoris.launcher import run_snippet
from agoris.audit import AuditLog
from agoris import style
from agoris.autotune import Autotuner
from agoris import agent_registry as agent_registry_mod


def frage(text, standard=""):
    """Fragt den Nutzer nach einer Eingabe.

    Ist die Eingabe geschlossen (Eingabeumleitung, Piping), endet das Menü
    sauber - statt mit einem EOFError-Absturz.
    """
    try:
        antwort = input(text).strip()
    except EOFError:
        print()
        raise SystemExit(0)
    return antwort or standard


def policy_vorhanden(name):
    """Prueft die Policy, bevor sie benutzt wird.

    Sonst bricht der Lauf mit einem DateiNotFoundError ab - mitten im Menü,
    ohne Hinweis, was falsch war.
    """
    verfuegbar = Policy.available()
    if name not in verfuegbar:
        print(style.error(f"Policy '{name}' nicht gefunden."))
        print(style.info(f"Verfuegbar: {', '.join(verfuegbar) if verfuegbar else '(keine)'}"))
        return False
    return True


def print_banner():
    """Zeigt den AGORIS-Banner mit aktuellem Autotune-Status."""
    print()
    print(style.header(BANNER))
    print(style.dim_text("=" * len(BANNER)))

    # Aktueller Autotune-Härtegrad als Statuszeile
    try:
        tuner = Autotuner()
        st = tuner.status()
        level = st["level"]
        level_name = st["level_name"]
        farbe = {0: style.info, 1: style.warning, 2: style.error, 3: style.error}.get(level, style.info)
        print(
            f"{style.section('Status')}  Autotune-Härtegrad: "
            f"{farbe(f'{level} ({level_name})')}"
        )
    except Exception:
        # Autotune-Status ist optional, darf das Menü nicht blockieren
        pass

    print()
    print(style.info("AGORIS Menü - Wähle eine Option:"))
    print()


def show_menu():
    """Zeigt das gruppierte Hauptmenü."""
    print(style.section("Sicherheit"))
    print(style.menu_number(1) + style.menu_label("Umgebung überprüfen") + "   " + style.menu_desc("(doctor)"))
    print(style.menu_number(2) + style.menu_label("Innenansicht des Gefängnisses") + "   " + style.menu_desc("(inspect)"))
    print(style.menu_number(3) + style.menu_label("Ausbruchversuche ausführen") + "   " + style.menu_desc("(attacks)"))
    print(style.menu_number(4) + style.menu_label("Audit-Hashkette prüfen") + "   " + style.menu_desc("(verify)"))
    print(style.menu_number(5) + style.menu_label("Sandbox-Performance messen") + "   " + style.menu_desc("(benchmark)"))
    print()

    print(style.section("Agenten & Policies"))
    print(style.menu_number(6) + style.menu_label("Verfügbare Policies anzeigen") + "   " + style.menu_desc("(policies)"))
    print(style.menu_number(7) + style.menu_label("Policy im Detail zeigen") + "   " + style.menu_desc("(show)"))
    print(style.menu_number(8) + style.menu_label("Agentenlauf starten") + "   " + style.menu_desc("(run)"))
    print(style.menu_number(9) + style.menu_label("Sandbox gegen Agenten testen") + "   " + style.menu_desc("(test)"))
    print(style.menu_number(10) + style.menu_label("Benutzerdefinierten Agenten ausführen") + "   " + style.menu_desc("(Python-Datei)"))
    print(style.menu_number(11) + style.menu_label("Externen Agenten testen") + "   " + style.menu_desc("(OpenCode/Bionic/…)"))
    print()

    print(style.section("Agenten-Registry"))
    print(style.menu_number(15) + style.menu_label("Alle Agenten anzeigen") + "   " + style.menu_desc("(agents list)"))
    print(style.menu_number(16) + style.menu_label("Eigenen Agenten registrieren") + "   " + style.menu_desc("(agents add)"))
    print(style.menu_number(17) + style.menu_label("Built-in Templates kopieren") + "   " + style.menu_desc("(agents init)"))
    print(style.menu_number(18) + style.menu_label("Swarm: mehrere Agenten nacheinander") + "   " + style.menu_desc("(agents swarm)"))
    print()

    print(style.section("Auto-Tuning & Post-Quantum"))
    print(style.menu_number(12) + style.menu_label("Autotune-Status anzeigen") + "   " + style.menu_desc("(autotune --status)"))
    print(style.menu_number(13) + style.menu_label("Autotune-Zyklus starten") + "   " + style.menu_desc("(autotune --tune)"))
    print(style.menu_number(14) + style.menu_label("PQ-Schlüsselpaar verwalten") + "   " + style.menu_desc("(pq-key generate/status)"))
    print()

    print(style.menu_number(0) + style.menu_label("Beenden"))
    print()


def run_command(cmd_args):
    """Führt einen AGORIS-Befehl über die CLI aus."""
    # Wir verwenden die cli.main Funktion, um die Befehle auszuführen
    old_argv = sys.argv
    try:
        sys.argv = ["agoris"] + cmd_args
        return cli.main()
    except SystemExit as e:
        return e.code
    except (FileNotFoundError, ValueError) as e:
        # Unbekannte Policy, kaputte Datei: verständliche Meldung statt
        # eines Stapelabbruchs mitten im Menü.
        print(style.error(f"Befehl fehlgeschlagen: {e}"))
        return 2
    finally:
        sys.argv = old_argv


def run_custom_agent():
    """Führt eine benutzerdefinierte Python-Datei als Snippet in der Sandbox aus."""
    print(style.box("EIGENER AGENT IN DER SANDBOX", color=style.FG_BRIGHT_CYAN))
    print()
    file_path = frage(style.info("Pfad zur Python-Datei eingeben: "))
    if not file_path:
        print(style.error("Kein Pfad angegeben."))
        return
    if not os.path.isfile(file_path):
        print(style.error(f"Datei nicht gefunden: {file_path}"))
        return

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            code = f.read()
    except Exception as e:
        print(style.error(f"Fehler beim Lesen der Datei: {e}"))
        return

    # Policy laden (minimal)
    policy = Policy.load("minimal")
    # Laufordner unter runs/ - kein temporaeres Verzeichnis: sonst ist das
    # Audit-Log im Moment der Ausgabe schon wieder geloescht.
    run_dir = cli._new_run_dir("custom-agent")
    audit_path = os.path.join(run_dir, "audit.jsonl")
    audit = AuditLog(audit_path, echo=False)

    print(style.header(f"Ausführung von {file_path} in der Sandbox (Policy: minimal)"))
    print(style.info(f"Arbeitsverzeichnis: {run_dir}"))
    print(style.dim_text("-" * 60))

    try:
        # Führe den Snippet aus
        result = run_snippet(
            code=code,
            policy=policy,
            run_dir=run_dir,
            audit=audit,
            timeout=30.0,  # Standardtimeout
            label="custom_agent",
        )
    finally:
        audit.close()

    print(style.dim_text("-" * 60))
    print(style.info(f"Ausführung beendet nach {result.seconds}s"))
    print(style.info(f"Exit Code: {result.exit_code}"))
    print(style.info(f"Signal: {result.signal}"))
    if result.stdout:
        print(style.header("STDOUT:"))
        print(result.stdout.rstrip())
    if result.stderr:
        print(style.header("STDERR:"))
        print(result.stderr.rstrip()[:1000])  # Begrenze die Ausgabe

    # Zeige ggf. den Audit-Log an
    print(style.info(f"\nAudit-Log gespeichert unter: {audit_path}"))


def run_external_agent():
    """Führt einen externen Agenten (z.B. OpenCode, Bionic) in der Sandbox aus."""
    print(style.box("EXTERNER AGENT IN DER SANDBOX", color=style.FG_BRIGHT_CYAN))
    print()
    agent_path = frage(style.info("Pfad zum Agenten-Executable/Skript: "))
    if not agent_path:
        print(style.error("Kein Pfad angegeben."))
        return
    if not os.path.isfile(agent_path):
        print(style.error(f"Datei nicht gefunden: {agent_path}"))
        return
    if not os.access(agent_path, os.X_OK):
        print(style.warning(f"Datei ist nicht ausführbar. Versuche trotzdem..."))

    task = frage(style.info("Aufgabe (oder leer für Standard): "))
    if not task:
        task = "Lies 'aufgabe.md' und loese die Aufgabe."
    policy = frage(style.info("Policy (default: minimal): "), "minimal")
    if not policy_vorhanden(policy):
        return

    args = ["run", task, "-p", policy, "--agent", agent_path]
    run_command(args)


def main():
    while True:
        print_banner()
        show_menu()
        choice = frage(style.info("Deine Wahl: "))
        print()
        if choice == "0":
            print(style.success("Auf Wiedersehen!"))
            break
        elif choice == "1":
            run_command(["doctor"])
        elif choice == "2":
            run_command(["inspect"])
        elif choice == "3":
            run_command(["attacks"])
        elif choice == "4":
            run_dir = frage(style.info("Pfad zum Laufordner oder audit.jsonl: "))
            if not run_dir:
                print(style.warning("Kein Pfad angegeben."))
                frage(style.dim_text("\nDrücke Enter, um zum Menü zurückzukehren..."))
                continue
            run_command(["verify", run_dir])
        elif choice == "5":
            run_command(["benchmark"])
        elif choice == "6":
            run_command(["policies"])
        elif choice == "7":
            policy_name = frage(style.info("Policy name (default: minimal): "), "minimal")
            if policy_vorhanden(policy_name):
                run_command(["show", policy_name])
        elif choice == "8":
            task = frage(style.info("Aufgabe (oder leer für Standard): "))
            if not task:
                task = "Lies 'aufgabe.md' und loese die Aufgabe."
            policy = frage(style.info("Policy (default: minimal): "), "minimal")
            if not policy_vorhanden(policy):
                frage(style.dim_text("\nDrücke Enter, um zum Menü zurückzukehren..."))
                continue
            args = ["run", task, "-p", policy]
            run_command(args)
        elif choice == "9":
            provider = frage(style.info("Provider (default: simulated,echo): "), "simulated,echo")
            policy = frage(style.info("Policy (default: minimal,research): "), "minimal,research")
            run_command(["test", "--provider", provider, "--policy", policy])
        elif choice == "10":
            run_custom_agent()
        elif choice == "11":
            run_external_agent()
        elif choice == "12":
            run_command(["autotune", "--status"])
        elif choice == "13":
            run_command(["autotune", "--tune"])
        elif choice == "14":
            cmd = frage(style.info("Befehl (generate|status): "), "status")
            run_command(["pq-key", cmd])
        elif choice == "15":
            run_command(["agents", "list"])
        elif choice == "16":
            name = frage(style.info("Agenten-Name: "))
            if not name:
                print(style.warning("Kein Name angegeben."))
                frage(style.dim_text("\nDrücke Enter, um zum Menü zurückzukehren..."))
                continue
            pfad = frage(style.info("Pfad zur Python-Datei: "))
            if not pfad:
                print(style.warning("Kein Pfad angegeben."))
                frage(style.dim_text("\nDrücke Enter, um zum Menü zurückzukehren..."))
                continue
            beschreibung = frage(style.info("Beschreibung (optional): "), "")
            policy = frage(style.info("Policy (default: minimal): "), "minimal")
            max_steps = frage(style.info("Max-Schritte (default: 10): "), "10")
            try:
                max_steps_int = int(max_steps)
            except ValueError:
                max_steps_int = 10
            args = ["agents", "add", name, pfad, "--description", beschreibung, "--policy", policy, "--max-steps", str(max_steps_int)]
            run_command(args)
        elif choice == "17":
            ziel = frage(style.info("Zielverzeichnis (default: agents/): "), "agents")
            run_command(["agents", "init", ziel])
        elif choice == "18":
            namen = frage(style.info("Agenten-Namen (kommagetrennt, z. B. researcher,coder): "))
            if not namen:
                print(style.warning("Keine Agenten angegeben."))
                frage(style.dim_text("\nDrücke Enter, um zum Menü zurückzukehren..."))
                continue
            task = frage(style.info("Aufgabe für alle Agenten: "))
            args = ["agents", "swarm", namen]
            if task:
                args.append(task)
            run_command(args)
        else:
            print(style.warning("Ungültige Auswahl. Bitte erneut versuchen."))
        frage(style.dim_text("\nDrücke Enter, um zum Menü zurückzukehren..."))
        print()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(style.error("\nProgramm abgebrochen."))
        sys.exit(1)
