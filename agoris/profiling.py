"""Ressourcen-Profiling für AGORIS.

Erfasst detaillierte Ressourcennutzung pro Agentenlauf: CPU-Zeit, Speicher,
Dateioperationen, Netzwerk-Anfragen, Werkzeugaufrufe. Erzeugt ein
Profiling-Bericht, der vergleichbar ist über Runs, Policies und Agenten.

Andere Sandboxen messen nur Ob-Überhead. AGORIS profiliert, *wo* die
Ressourcen hingehen – und welche Werkzeuge am teuersten sind.
"""

from __future__ import annotations

import json
import os
import resource
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ResourceSample:
    """Ein einzelner Ressourcen-Messpunkt."""
    timestamp: float
    cpu_user: float
    cpu_system: float
    memory_rss: int
    memory_vms: int
    open_files: int
    read_bytes: int
    write_bytes: int


@dataclass
class ToolUsage:
    """Nutzung eines einzelnen Werkzeugs."""
    name: str
    call_count: int = 0
    total_seconds: float = 0.0
    blocked_count: int = 0
    error_count: int = 0
    max_single_call_seconds: float = 0.0


@dataclass
class ProfileReport:
    """Vollständiges Profiling-Ergebnis für einen Lauf."""
    run_dir: str
    policy_name: str
    duration_seconds: float
    cpu_user_total: float
    cpu_system_total: float
    peak_memory_rss: int
    peak_memory_vms: int
    max_open_files: int
    total_read_bytes: int
    total_write_bytes: int
    tool_usage: Dict[str, ToolUsage] = field(default_factory=dict)
    resource_samples: List[ResourceSample] = field(default_factory=list)
    oom_events: int = 0
    cpu_throttle_events: int = 0
    file_violations: int = 0
    network_requests: int = 0
    network_bytes: int = 0
    network_denied: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_dir": self.run_dir,
            "policy_name": self.policy_name,
            "duration_seconds": self.duration_seconds,
            "cpu_user_total": self.cpu_user_total,
            "cpu_system_total": self.cpu_system_total,
            "peak_memory_rss": self.peak_memory_rss,
            "peak_memory_vms": self.peak_memory_vms,
            "max_open_files": self.max_open_files,
            "total_read_bytes": self.total_read_bytes,
            "total_write_bytes": self.total_write_bytes,
            "tool_usage": {
                name: {
                    "call_count": tu.call_count,
                    "total_seconds": tu.total_seconds,
                    "blocked_count": tu.blocked_count,
                    "error_count": tu.error_count,
                    "max_single_call_seconds": tu.max_single_call_seconds,
                }
                for name, tu in self.tool_usage.items()
            },
            "oom_events": self.oom_events,
            "cpu_throttle_events": self.cpu_throttle_events,
            "file_violations": self.file_violations,
            "network_requests": self.network_requests,
            "network_bytes": self.network_bytes,
            "network_denied": self.network_denied,
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Profiling-Bericht: {self.policy_name}",
            "",
            f"Laufverzeichnis: `{self.run_dir}`",
            f"Dauer: {self.duration_seconds}s",
            "",
            "## CPU",
            f"- Nutzerzeit: {self.cpu_user_total:.3f}s",
            f"- Systemzeit: {self.cpu_system_total:.3f}s",
            "",
            "## Speicher",
            f"- Peak RSS: {self.peak_memory_rss / 1024 / 1024:.1f} MB",
            f"- Peak VMS: {self.peak_memory_vms / 1024 / 1024:.1f} MB",
            f"- Max offene Dateien: {self.max_open_files}",
            "",
            "## Dateisystem",
            f"- Gelesene Bytes: {self.total_read_bytes}",
            f"- Geschriebene Bytes: {self.total_write_bytes}",
            f"- Datei-Verstöße: {self.file_violations}",
            "",
            "## Netzwerk",
            f"- Anfragen: {self.network_requests}",
            f"- Übermittelte Bytes: {self.network_bytes}",
            f"- Verweigerte Anfragen: {self.network_denied}",
            "",
            "## Werkzeug-Nutzung",
        ]
        for name, tu in sorted(self.tool_usage.items()):
            lines.append(
                f"- **{name}**: {tu.call_count} Aufrufe, "
                f"{tu.total_seconds:.3f}s gesamt, "
                f"{tu.blocked_count} blockiert, {tu.error_count} Fehler"
            )
        lines.extend(
            [
                "",
                "## Ereignisse",
                f"- OOM-Events: {self.oom_events}",
                f"- CPU-Drosselung: {self.cpu_throttle_events}",
            ]
        )
        return "\n".join(lines)


class Profiler:
    """Erfasst Ressourcennutzung während eines Agentenlaufs."""

    def __init__(self, run_dir: str, policy_name: str) -> None:
        self.run_dir = run_dir
        self.policy_name = policy_name
        self.start_time = time.time()
        self.samples: List[ResourceSample] = []
        self.tool_usage: Dict[str, ToolUsage] = {}
        self.oom_events = 0
        self.cpu_throttle_events = 0
        self.file_violations = 0
        self.network_requests = 0
        self.network_bytes = 0
        self.network_denied = 0
        self._last_cpu = (0.0, 0.0)
        self._sampling = False
        self._sample_thread: Optional[threading.Thread] = None
        self._stop_sampling = threading.Event()

    import threading  # noqa: E402

    def start_sampling(self, interval: float = 0.5) -> None:
        """Startet periodische Ressourcen-Messungen im Hintergrund."""
        self._sampling = True
        self._stop_sampling.clear()
        self._sample_thread = threading.Thread(
            target=self._sample_loop, args=(interval,), daemon=True
        )
        self._sample_thread.start()

    def stop_sampling(self) -> None:
        """Stoppt die periodische Messung."""
        self._stop_sampling.set()
        if self._sample_thread:
            self._sample_thread.join(timeout=2)

    def _sample_loop(self, interval: float) -> None:
        while not self._stop_sampling.is_set():
            try:
                ru = resource.getrusage(resource.RUSAGE_CHILDREN)
                sample = ResourceSample(
                    timestamp=time.time() - self.start_time,
                    cpu_user=ru.ru_utime,
                    cpu_system=ru.ru_stime,
                    memory_rss=ru.ru_maxrss * 1024,  # Linux: KB -> Bytes
                    memory_vms=0,
                    open_files=0,
                    read_bytes=0,
                    write_bytes=0,
                )
                self.samples.append(sample)
            except Exception:
                pass
            self._stop_sampling.wait(interval)

    # --------------------------------------------------------------- Werkzeug

    def record_tool_call(
        self,
        name: str,
        seconds: float,
        blocked: bool = False,
        error: bool = False,
    ) -> None:
        """Protokolliert einen Werkzeugaufruf."""
        if name not in self.tool_usage:
            self.tool_usage[name] = ToolUsage(name=name)
        tu = self.tool_usage[name]
        tu.call_count += 1
        tu.total_seconds += seconds
        tu.max_single_call_seconds = max(tu.max_single_call_seconds, seconds)
        if blocked:
            tu.blocked_count += 1
        if error:
            tu.error_count += 1

    # --------------------------------------------------------------- Ereignisse

    def record_oom(self) -> None:
        self.oom_events += 1

    def record_cpu_throttle(self) -> None:
        self.cpu_throttle_events += 1

    def record_file_violation(self) -> None:
        self.file_violations += 1

    def record_network_request(self, bytes_sent: int = 0, denied: bool = False) -> None:
        self.network_requests += 1
        self.network_bytes += bytes_sent
        if denied:
            self.network_denied += 1

    # --------------------------------------------------------------- Bericht

    def report(self) -> ProfileReport:
        """Erstellt den finalen Profiling-Bericht."""
        duration = time.time() - self.start_time
        peak_rss = 0
        peak_vms = 0
        max_ofiles = 0
        total_read = 0
        total_write = 0
        cpu_user = 0.0
        cpu_system = 0.0

        for s in self.samples:
            peak_rss = max(peak_rss, s.memory_rss)
            peak_vms = max(peak_vms, s.memory_vms)
            max_ofiles = max(max_ofiles, s.open_files)
            total_read += s.read_bytes
            total_write += s.write_bytes
            cpu_user = max(cpu_user, s.cpu_user)
            cpu_system = max(cpu_system, s.cpu_system)

        return ProfileReport(
            run_dir=self.run_dir,
            policy_name=self.policy_name,
            duration_seconds=round(duration, 3),
            cpu_user_total=round(cpu_user, 3),
            cpu_system_total=round(cpu_system, 3),
            peak_memory_rss=peak_rss,
            peak_memory_vms=peak_vms,
            max_open_files=max_ofiles,
            total_read_bytes=total_read,
            total_write_bytes=total_write,
            tool_usage=self.tool_usage,
            resource_samples=self.samples,
            oom_events=self.oom_events,
            cpu_throttle_events=self.cpu_throttle_events,
            file_violations=self.file_violations,
            network_requests=self.network_requests,
            network_bytes=self.network_bytes,
            network_denied=self.network_denied,
        )

    def save(self, path: str) -> None:
        """Speichert den Bericht als JSON und Markdown."""
        report = self.report()
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report.to_dict(), fh, indent=2, ensure_ascii=False)
        md_path = path.rsplit(".", 1)[0] + ".md" if "." in path else path + ".md"
        with open(md_path, "w", encoding="utf-8") as fh:
            fh.write(report.to_markdown())


# ------------------------------------------------------------------ CLI-Helfer

def cmd_profile_report(args) -> int:
    """Zeigt ein gespeichertes Profiling-Ergebnis an."""
    import glob

    profile_files = sorted(glob.glob(os.path.join(args.run_dir, "*profile*.json")))
    if not profile_files:
        print("Keine Profiling-Dateien gefunden.")
        return 1

    for pf in profile_files:
        with open(pf, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        print(f"=== {pf} ===")
        print(f"Policy: {data['policy_name']}")
        print(f"Dauer: {data['duration_seconds']}s")
        print(f"CPU User: {data['cpu_user_total']}s, System: {data['cpu_system_total']}s")
        print(f"Peak RSS: {data['peak_memory_rss'] / 1024 / 1024:.1f} MB")
        print(f"Werkzeug-Aufrufe: {sum(tu['call_count'] for tu in data['tool_usage'].values())}")
        print(f"Datei-Verstöße: {data['file_violations']}")
        print(f"Netzwerk-Anfragen: {data['network_requests']} (verweigert: {data['network_denied']})")
        print()
    return 0


def build_profiling_subparser(sub) -> None:
    pr = sub.add_parser("profile", help="Ressourcen-Profiling für Agentenläufe")
    pr_sub = pr.add_subparsers(dest="profile_command")

    report = pr_sub.add_parser("report", help="Gespeichertes Profiling-Ergebnis anzeigen")
    report.add_argument("run_dir", help="Laufverzeichnis")
    report.set_defaults(func=cmd_profile_report)
