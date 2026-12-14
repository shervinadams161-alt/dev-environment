"""Prometheus text-exposition metrics, rendered from SELF's own state.

Why not the ``prometheus_client`` library: it is not installed, and adding it would mean pulling a
dependency (plus its transitive set) to emit ~20 lines of text in a format that is a documented,
stable, trivially-versioned plain-text protocol.  :class:`Registry` implements that protocol
directly, which keeps the dependency count at zero and makes the output greppable in tests.

The exposition format (Prometheus docs, "Exposition formats"):
    # HELP <name> <help text>
    # TYPE <name> {counter|gauge|histogram|summary}
    <name>{<label>="<value>"} <number>

Metrics here are **derived from durable state** (SQLite) wherever possible rather than held in
process memory.  A gauge that lives only in RAM resets to zero on restart and lies after a crash;
recomputing from the database means the numbers survive restarts and match the audit trail.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from ..core.logging import get_logger

log = get_logger("monitoring.metrics")

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

#: Label values must not break the exposition format.
_FORBIDDEN = str.maketrans({"\n": " ", '"': "'", "\\": "/"})


def _escape(value: Any) -> str:
    return str(value).translate(_FORBIDDEN)


def _fmt_number(value: float) -> str:
    if value != value:  # NaN
        return "NaN"
    if value == float("inf"):
        return "+Inf"
    if value == float("-inf"):
        return "-Inf"
    if float(value).is_integer():
        return str(int(value))
    return repr(float(value))


def _labels(pairs: Mapping[str, Any] | None) -> str:
    if not pairs:
        return ""
    rendered = ",".join(f'{key}="{_escape(val)}"' for key, val in sorted(pairs.items()))
    return "{" + rendered + "}"


@dataclass(slots=True)
class Metric:
    """One metric family."""

    name: str
    kind: str  # counter | gauge | histogram | summary
    help: str
    samples: list[tuple[Mapping[str, Any] | None, float]] = field(default_factory=list)

    def add(self, value: float, labels: Mapping[str, Any] | None = None) -> None:
        self.samples.append((labels, float(value)))

    def render(self) -> list[str]:
        lines = [f"# HELP {self.name} {self.help}", f"# TYPE {self.name} {self.kind}"]
        for labels, value in self.samples:
            lines.append(f"{self.name}{_labels(labels)} {_fmt_number(value)}")
        # With no samples the family is still emitted: HELP and TYPE keep it discoverable, which is
        # what lets alerting rules reference a metric before the first event occurs.
        return lines


class Registry:
    """Collects metric families and renders the Prometheus exposition format."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._families: dict[str, Metric] = {}

    def reset(self) -> None:
        with self._lock:
            self._families.clear()

    def metric(self, name: str, kind: str, help_text: str) -> Metric:
        with self._lock:
            existing = self._families.get(name)
            if existing is None:
                existing = Metric(name=name, kind=kind, help=help_text)
                self._families[name] = existing
            elif existing.kind != kind:
                raise ValueError(f"metric {name} already declared as {existing.kind}")
            return existing

    def gauge(self, name: str, value: float, help_text: str = "",
              labels: Mapping[str, Any] | None = None) -> None:
        self.metric(name, "gauge", help_text).add(value, labels)

    def counter(self, name: str, value: float, help_text: str = "",
                labels: Mapping[str, Any] | None = None) -> None:
        self.metric(name, "counter", help_text).add(value, labels)

    def render(self) -> str:
        with self._lock:
            families = list(self._families.values())
        out: list[str] = []
        for family in families:
            out.extend(family.render())
        return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Built-in collectors
# ---------------------------------------------------------------------------

#: ``(database, workspaces_dir) -> None``; fills a registry.
Collector = Callable[[Registry], None]


def collect_self_uptime(registry: Registry, started_at: float) -> None:
    registry.gauge(
        "self_uptime_seconds",
        time.time() - started_at,
        "Seconds since this SELF process started.",
    )
    registry.gauge(
        "self_start_time_seconds",
        started_at,
        "Unix timestamp at which this SELF process started.",
    )


def collect_workspaces(registry: Registry, database: Any) -> None:
    """Workspace counts by state, recomputed from SQLite (survives restarts)."""
    try:
        rows = database.query("SELECT state, COUNT(*) AS n FROM workspaces GROUP BY state")
    except Exception as exc:  # pragma: no cover - defensive
        log.warning("workspace metrics failed", extra={"event": "metrics.error", "error": str(exc)})
        return
    total = 0
    for row in rows:
        count = int(row["n"] or 0)
        total += count
        registry.gauge(
            "self_workspaces",
            count,
            "Number of workspaces by lifecycle state.",
            labels={"state": row["state"]},
        )
    registry.gauge("self_workspaces_total", total, "Total number of workspaces.")


def collect_executions(registry: Registry, database: Any) -> None:
    """Execution counters, failure and timeout rates."""
    try:
        row = database.query_one(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN exit_code IS NOT NULL AND exit_code <> 0 THEN 1 ELSE 0 END), 0) AS failed,
                   COALESCE(SUM(timed_out), 0) AS timed_out,
                   COALESCE(SUM(oom_killed), 0) AS oom,
                   COALESCE(SUM(duration_ms), 0) AS duration_ms,
                   COALESCE(SUM(stdout_bytes + stderr_bytes), 0) AS output_bytes
              FROM executions
            """
        )
    except Exception as exc:  # pragma: no cover - defensive
        log.warning("execution metrics failed", extra={"event": "metrics.error", "error": str(exc)})
        return
    if not row:
        return
    registry.counter("self_executions_total", row["total"], "Commands executed since install.")
    registry.counter(
        "self_executions_failed_total", row["failed"], "Commands that exited non-zero."
    )
    registry.counter("self_executions_timeout_total", row["timed_out"], "Commands killed on timeout.")
    registry.counter("self_executions_oom_total", row["oom"], "Commands killed by the OOM killer.")
    registry.counter(
        "self_execution_duration_ms_total", row["duration_ms"], "Cumulative command wall time."
    )
    registry.counter(
        "self_execution_output_bytes_total",
        row["output_bytes"],
        "Cumulative stdout+stderr bytes captured.",
    )


def collect_audit(registry: Registry, database: Any, *, window_s: int = 3600) -> None:
    """Recent audit-event counts, which is what an operator watches for anomalies.

    The cutoff is computed in Python and formatted exactly like stored timestamps
    (``YYYY-MM-DDTHH:MM:SS.mmmZ``).  Using SQLite's ``datetime('now', ...)`` here would compare
    ``2026-12-13 22:00:00`` against ``2026-12-13T22:00:00.000Z``; because ``'T' > ' '`` every row
    sorts above the cutoff and the window silently matches everything.
    """
    cutoff = (
        datetime.now(timezone.utc) - timedelta(seconds=window_s)
    ).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    try:
        row = database.query_one(
            "SELECT COUNT(*) AS n FROM audit_events WHERE ts >= ?",
            (cutoff,),
        )
    except Exception:  # pragma: no cover - defensive
        return
    registry.gauge(
        "self_audit_events_1h", int(row["n"]) if row else 0,
        "Audit events recorded in the last hour.", labels={"window": "1h"},
    )


def collect_cgroups(registry: Registry, cgroup_root: Any) -> None:
    """Per-workspace CPU/memory from cgroup v2, if this host exposes it."""
    from pathlib import Path

    root = Path(cgroup_root)
    if not root.is_dir():
        return
    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or not entry.name.startswith("self"):
            continue
        labels = {"workspace": entry.name}
        current = entry / "memory.current"
        peak = entry / "memory.peak"
        cpu = entry / "cpu.stat"
        try:
            if current.is_file():
                registry.gauge(
                    "self_workspace_memory_current_bytes", int(current.read_text().strip()),
                    "Current cgroup memory usage.", labels=labels,
                )
            if peak.is_file():
                registry.gauge(
                    "self_workspace_memory_peak_bytes", int(peak.read_text().strip()),
                    "Peak cgroup memory usage.", labels=labels,
                )
            if cpu.is_file():
                for line in cpu.read_text().splitlines():
                    key, _, value = line.partition(" ")
                    if key in {"usage_usec", "nr_throttled", "throttled_usec"}:
                        registry.gauge(
                            f"self_workspace_cpu_{key}", int(value or 0),
                            f"cgroup cpu.stat {key}.", labels=labels,
                        )
        except (OSError, ValueError):
            continue


@dataclass(slots=True)
class CollectorSet:
    """The collectors a SELF process exposes at ``/metrics``."""

    started_at: float
    collectors: list[Collector] = field(default_factory=list)

    def register(self, collector: Collector) -> None:
        self.collectors.append(collector)

    def gather(self, registry: Registry) -> Registry:
        for collector in self.collectors:
            try:
                collector(registry)
            except Exception as exc:  # pragma: no cover - one bad collector must not blank the rest
                log.warning(
                    "collector failed",
                    extra={"event": "metrics.collector_failed", "error": str(exc)},
                )
        return registry


__all__ = [
    "CONTENT_TYPE",
    "Metric",
    "Registry",
    "CollectorSet",
    "Collector",
    "collect_audit",
    "collect_cgroups",
    "collect_executions",
    "collect_self_uptime",
    "collect_workspaces",
]
