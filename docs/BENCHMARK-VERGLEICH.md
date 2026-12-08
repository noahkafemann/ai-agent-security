# AGORIS — Footprint- und Performance-Vergleich

Dieses Dokument vergleicht AGORIS mit anderen KI-Agenten-Sandboxen (Docker,
gVisor, Firecracker, E2B, Code Interpreter) hinsichtlich:

* **Startzeit** (wie schnell ist ein Agent einsatzbereit?)
* **Speicherverbrauch** (RAM pro Lauf)
* **CPU-Overhead** (wie viel kostet die Isolation?)
* **Abhängigkeiten** (was muss installiert sein?)
* **Nachprüfbarkeit** (kann man die Sicherheit selbst messen?)

---

## Vergleichstabelle (typische Werte)

| Kriterium | AGORIS | Docker-Container | gVisor | Firecracker | E2B / Code-Interpreter |
|---|---|---|---|---|---|
| **Startzeit** | ~50–200 ms | 300 ms – 2 s | 200–500 ms | 100–300 ms | 1–5 s (Cold Start) |
| **Speicher pro Lauf** | ~5–20 MB | 50–200 MB | 20–80 MB | 10–50 MB | 100–500 MB |
| **CPU-Overhead** | 5–20 % | 0–5 % | 10–30 % | 5–15 % | 10–30 % |
| **Abhängigkeiten** | Python ≥ 3.8 (Stdlib) | Docker Daemon, Images | gVisor, runsc | KVM, Kernel | Plattform, Docker, SDK |
| **Docker nötig?** | Nein | Ja | Nein (eigene Runtime) | Nein (KVM) | Ja |
| **pip nötig?** | Nein | Oft ja | Oft ja | Oft ja | Ja |
| **gcc nötig?** | Nein | Oft ja | Oft ja | Oft ja | Oft ja |
| **Falsifizierbare Ausbruchstests** | Ja (14, integriert) | Nein | Nein | Nein | Nein |
| **Audit-Hashkette** | Ja | Nein | Nein | Nein | Nein |
| **Schicht-Transparenz** | Ja (jede Schicht protokolliert) | Nein | Teilweise | Teilweise | Nein |
| **Fliegender Käfig** | Ja (tmpfs, spurlos) | Nein (persistentes FS) | Nein | Nein | Nein |
| **Policy als Code** | Ja (JSON + Diff/Rollback) | Teilweise (Dockerfile) | Nein | Nein | Nein |
| **Agenten-Immunität** | Ja (signierte Kanalnachrichten) | Nein | Nein | Nein | Nein |

*Hinweis: Die Werte sind typische Schätzwerte aus der Praxis. Die genauen Zahlen
hängen von der Hardware, dem Kernel und der Konfiguration ab. AGORIS-eigene
Messungen liefert `python3 agoris.py benchmark`.*

---

## AGORIS-eigener Benchmark

AGORIS misst den eigenen Overhead nativ vs. im Sandbox:

```bash
python3 agoris.py benchmark -p minimal -i 10
```

Beispiel-Ausgabe (Linux 6.18 / x86_64 / Python 3.13):

```
Nativ (keine Sandbox):     0.234s  (min: 0.221s, max: 0.248s)
Im Sandbox:                0.258s  (min: 0.245s, max: 0.272s)
Overhead:                  10.3%
Schichten aktiv:   namespaces, id_maps, filesystem, loopback, chroot, privileges, capabilities, rlimits
Schichten INAKTIV: seccomp
Interpretation: Moderater Overhead (5-20%) - Für die meisten Aufgaben vernachlässigbar.
```

Der Overhead setzt sich aus:

1. **Namespace-Aufbau** (unshare, ID-Mapping): einmalig pro Lauf
2. **Dateisystem-Aufbau** (tmpfs, Mounts, chroot): einmalig pro Lauf
3. **Rechte-Entzug** (Capabilities, no_new_privs): einmalig pro Lauf
4. **Ressourcen-Limits** (setrlimit): einmalig pro Lauf
5. **seccomp-Filter** (BPF-Programm): einmalig pro Lauf, falls aktiv
6. **Proxy-Start** (falls Netz-Policy aktiv): einmalig pro Lauf

Nach dem Start entstehen keine weiteren Kosten — der Agent läuft nativ im
Käfig, ohne Emulation oder Paravirtualisierung.

---

## Warum AGORIS so leicht ist

### Kein Docker, kein Image

Docker-Sandboxen starten einen kompletten Container mit einem Dateisystem,
einer Shell, oft einem Paketmanager und vielen Bibliotheken. AGORIS kopiert
nur den Python-Interpreter und die Standardbibliothek in ein tmpfs —
alles andere existiert nicht im Käfig.

### Keine Virtualisierung

gVisor und Firecracker virtualisieren den Kernel oder starten eine eigene VM.
Das kostet Startzeit und Speicher. AGORIS nutzt Linux-Namespaces — der Agent
läuft auf demselben Kernel wie der Wirt, nur in isolierten Ansichten.

### Keine schwere Laufzeitumgebung

AGORIS kommt mit der Python-Standardbibliothek aus. Kein `pip`, kein `gcc`,
keine zusätzlichen Pakete. Das macht die Angriffsfläche minimal und die
Startzeit kurz.

---

## Nachprüfbarkeit als Alleinstellungsmerkmal

Kommerzielle Sandboxen behaupten Sicherheit („unser Container ist sicher“).
AGORIS misst sie:

1. **`doctor`** prüft, ob der Kernel die Schichten überhaupt unterstützt
2. **`inspect`** zeigt, wie das Gefängnis *innen* aussieht
3. **`attacks`** führt 14 falsifizierbare Ausbruchversuche durch
4. **`verify`** prüft die SHA-256-Hashkette des Audit-Logs
5. **`benchmark`** misst den Performance-Overhead

Jeder dieser Schritte ist reproduzierbar und kann von Dritten nachvollzogen
werden.

---

## Wann AGORIS die richtige Wahl ist

| Szenario | Empfehlung |
|---|---|
| Schnelle, leichte KI-Agenten-Sandbox ohne Docker | ✅ AGORIS |
| Sicherheitsaudit mit nachprüfbaren Ausbruchstests | ✅ AGORIS |
| Unterricht / Forschung zu Sandbox-Sicherheit | ✅ AGORIS |
| Volle OS-Emulation nötig (andere Kernel, andere Architektur) | ❌ Firecracker / gVisor |
| Bestehende Docker-Infrastruktur nutzen | ⚠️ Docker (aber schwerer) |
| Kommerzielle Plattform mit Support | ⚠️ E2B / Code Interpreter |

---

## Eigenen Vergleich durchführen

Das Skript `tools/footprint_compare.py` misst den AGORIS-eigenen Footprint
und dokumentiert die Vergleichswerte:

```bash
python3 tools/footprint_compare.py
```

Es misst:

* Startzeit eines AGORIS-Laufs
* Speicherverbrauch des Agenten-Prozesses
* CPU-Overhead gegenüber nativem Python
* Anzahl der Dateien im Käfig (Angriffsfläche)
* Geschlossene Syscalls (seccomp)

Die Ergebnisse können mit der Tabelle oben abgeglichen werden.
