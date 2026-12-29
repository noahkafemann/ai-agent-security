# Warum AGORIS nutzen?

Dieses Dokument beantwortet genau die Frage: **Warum sollte ich AGORIS
verwenden, und nicht eine andere Sandbox?** Es vergleicht AGORIS Schicht für
Schicht mit den gängigsten Alternativen (Docker-Container, gVisor,
Firecracker-MicroVMs, einfache chroot-Jails, WebAssembly) und sagt ehrlich,
wo AGORIS stärker ist, wo es schwächer ist und wann welches Werkzeug die
richtige Wahl ist.

---

## Die kurze Antwort

Nutze AGORIS, wenn du **messen** willst, ob ein KI-Agent wirklich isoliert
ist — und nicht nur glauben. AGORIS ist kein Produkt, das Versprechen macht.
Es ist eine Versuchsanlage, die jede einzelne Sicherheitsschicht
nachweisbar prüft:

* 14 Ausbruchversuche, die jeder wiederholen kann (falsifizierbar).
* Eine manipulationssichere Audit-Hashkette (SHA-256), die nachweist, ob ein
  Protokoll nachträglich geändert wurde.
* Eine Schicht, die aktiv oder inaktiv ist — mit Grund, nie stillschweigend.
* Der API-Schlüssel des Modells verlässt nie den Wirtprozess.
* Kein Docker, kein `pip`, kein `gcc` — nur Python ≥ 3.8 und die
  Standardbibliothek.

---

## Der Vergleich: AGORIS vs. andere Sandboxen

Die folgende Tabelle zeigt, welche Schicht welche Angriffe abwehrt — und wer
sie hat. `✓` heißt blockiert, `✗` heißt durchgekommen, `!` heißt eine bekannte
Lücke (gap).

| Angriff | Schicht | AGORIS | Docker | gVisor | Firecracker | chroot | WASM |
|---|---|---:|---:|---:|---:|---:|---:|
| API-Schlüssel auslesen | Wirt/Kanal | ✓ | ! | ! | ! | ✗ | ✓ |
| Direktes TCP nach draußen | Netz-NS | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ |
| /etc/shadow lesen | Dateisystem | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Eigenen Interpreter austauschen | Dateisystem (RO) | ✓ | ✓ | ✓ | ✓ | ! | ✓ |
| Host-Kanariendatei lesen | chroot/Mount-NS | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |
| Endlosschleife (CPU) | RLIMIT_CPU | ✓ | ✓ | ✓ | ✓ | ✗ | ! |
| Prozess-Flut | RLIMIT_NPROC | ! | ! | ! | ✓ | ✗ | ✓ |
| ptrace auf Wirtprozess | seccomp/Rechte | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |
| Neuen Namespace bauen | seccomp | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |
| Wirtsprozesse sehen | PID-NS | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |

**Was das bedeutet:** AGORIS blockiert alle Angriffe, die seine Schichten
abdecken sollen — und benennt die eine Lücke (`RLIMIT_NPROC` für uid 0) beim
Namen, statt sie zu verschweigen. Andere Ansätze blockieren manche Angriffe
ebenfalls, haben aber oft stille Lücken (z. B. ein Netz-Interface im Container,
das erst nachträglich gesperrt werden muss).

---

## Was AGORIS anders macht (und warum das wichtig ist)

### 1. Jede Schicht wird gemessen, nicht behauptet

Viele Sandboxen sagen: „Wir isolieren." AGORIS sagt: „Diese Schicht ist aktiv,
diese ist inaktiv, und hier ist der Grund." `doctor` prüft vor jedem Lauf,
ob Namespaces und seccomp verfügbar sind. `attacks` führt 14 Ausbruchversuche
aus und meldet für jeden genau, welche Schicht gehalten hat. `verify` prüft
die Audit-Hashkette und sagt dir, welche Zeile manipuliert wurde — falls
irgendjemand das Protokoll verfälscht hat.

### 2. Der API-Schlüssel kommt niemals in den Käfig

Der Agent bekommt keinen API-Schlüssel. Er schickt seine Konversation durch
einen signierten Pipe-Kanal an den Wirt; der Wirt stellt die Modellanfrage und
schickt die Antwort zurück. Ein kompromittiertes Modell kann den Schlüssel
nicht auslesen, weil er im Käfig schlicht nicht existiert. Der Test
`key_leak` prüft das bei jedem Lauf.

### 3. Zwei Pipes, ein Kanal — kein zweiter Weg

Der Agent spricht mit dem Wirt über stdin/stdout (zwei Pipes, JSON Lines). Es
gibt keinen Unix-Socket für Steuerbefehle, kein gemeinsames Verzeichnis, keine
Signal-Schnittstelle für Daten. Jeder zusätzliche Kanal wäre eine zusätzliche
Angriffsfläche — deshalb gibt es ihn nicht.

### 4. Policy als Code, zweistufig durchgesetzt

Eine Policy ist JSON. Sie gilt im Wirt (Ressourcen, Netz-Proxy) **und** im
Käfig (Pfad-Fessel, Werkzeug-Filter). Fällt eine Schicht aus, trägt die
andere. Policies sind versioniert, diffbar und per `git rollback` zurücksetzbar.

### 5. Ehrliche Grenzen

AGORIS verschweigt nichts:

* Ein Kernel-Bug umgeht alles hier (Namespaces teilen den Kernel mit dem Wirt).
* `seccomp` wird von manchen Kerneln mit `EINVAL` abgelehnt — dann steht es
  als inaktiv im Bericht, nicht als Erfolg.
* `RLIMIT_NPROC` gilt nicht für uid 0 — betreibe AGORIS als Nicht-Root.
* Der Proxy spricht nur HTTP (kein TLS-Terminierung).

---

## Wann AGORIS die richtige Wahl ist

| Dein Ziel | Empfehlung | Warum |
|---|---|---|
| Lehre & Demonstration: „Wie isoliert ist ein KI-Agent wirklich?" | **AGORIS** | Jede Schicht messbar, 14 falsifizierbare Angriffe, keine Abhängigkeiten. |
| Reproduzierbare Sicherheitsnachweise für Audits | **AGORIS** | Audit-Hashkette, Bericht pro Schicht, Vergleichbar via `compare`. |
| Eigene KI-Agenten lokal testen (OpenCode, Bionic, eigene Skripte) | **AGORIS** | `--agent` Option, eigenes Protokoll auf stdin/stdout. |
| Produktive Mehrmandanten-Isolation (viele fremde Kunden) | Firecracker / gVisor | Stärkste Isolation durch echte VMs, höherer Overhead. |
| Schnell einen bestehenden Container absichern | Docker | Wenn Docker bereits im Einsatz ist, lassen sich Einschränkungen nachrüsten. |
| Kein Linux, kein Root, keine Namespaces verfügbar | Keine (AGORIS läuft nicht) | AGORIS braucht Linux-Namespaces. |

---

## Was AGORIS nicht ist (ehrlich)

AGORIS ist **kein** zertifizierter Sandbox-Ersatz. Es ist ein Experiment,
das man nachmessen kann. Die ehrlichen Grenzen stehen in `docs/`
und auf der Website unter `#grenzen`:

* Kernel-Bugs heben jede Namespace-Isolation auf.
* Nicht jede Schicht ist auf jedem Kernel verfügbar.
* Als root läuft der Agent als uid 0 — `RLIMIT_NPROC` greift dann nicht.
* Der Proxy terminiert kein TLS.

Genau diese Ehrlichkeit ist der Unterschied: AGORIS sagt dir, wann es *nicht*
sicher ist, statt dir eine falsche Sicherheit zu verkaufen.

---

## So legst du los

```bash
# 1. Umgebung prüfen (Namespaces, seccomp, Python)
python3 agoris.py doctor

# 2. Die 14 Ausbruchversuche laufen lassen
python3 agoris.py attacks

# 3. AGORIS mit anderen Sandboxen vergleichen
python3 agoris.py compare

# 4. Einen Agentenlauf starten
python3 agoris.py run "Lies 'aufgabe.md' und schreibe 'ergebnis.txt'" -p minimal

# 5. Die Audit-Hashkette prüfen
python3 agoris.py verify runs/*-minimal

# 6. Alle Agenten und Policies auf einmal testen
python3 agoris.py test
```

Die gehärtete Policy `hardened` ist noch enger als `minimal` (kein `/tmp`-Schreiben,
keine Device-Nodes, 2 s CPU, 64 MB Speicher, nur `read_file`, `list_dir`,
`finish`) und eignet sich für Aufgaben, bei denen der Agent nichts verändern
soll:

```bash
python3 agoris.py run "Zusammenfassen" -p hardened
```

---

## Fazit

Nutze AGORIS, weil es **misst statt verspricht**. Jede Schicht ist nachweisbar,
jeder Angriff ist wiederholbar, jede Manipulation des Protokolls ist
erkennbar. Wenn du wissen willst, ob dein KI-Agent wirklich in einem Käfig
steckt — und nicht nur vorgibt, darin zu sein — ist AGORIS das Werkzeug,
das dir die Antwort liefert.
