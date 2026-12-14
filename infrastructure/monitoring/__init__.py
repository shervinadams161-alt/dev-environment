"""Monitoring: metrics, tracing, log aggregation and health.

Design rule for this package: **no new runtime dependency and no redundant agent.**  Prometheus text
format, the OTel span data model and JSONL logs are all implemented directly against their published
formats.  That keeps SELF installable from PyPI-only egress and means a real Prometheus/Grafana/OTel
collector can consume the output as-is.
"""

from typing import Any

from .health import (
    CheckResult,
    Health,
    HealthReport,
    check_browser,
    check_cgroups,
    check_database,
    check_disk,
    check_gateway,
    check_profiles,
    run_checks,
)
from .logs import LogAggregator, LogRecord, parse_record
from .metrics import (
    CONTENT_TYPE,
    Collector,
    CollectorSet,
    Metric,
    Registry,
    collect_audit,
    collect_cgroups,
    collect_executions,
    collect_self_uptime,
    collect_workspaces,
)
from .server import MetricsServer
from .tracing import JsonlSpanExporter, NullExporter, Span, SpanExporter, Tracer

__all__ = [
    "CheckResult",
    "Collector",
    "CollectorSet",
    "CONTENT_TYPE",
    "Health",
    "HealthReport",
    "JsonlSpanExporter",
    "LogAggregator",
    "LogRecord",
    "Metric",
    "MetricsServer",
    "NullExporter",
    "Registry",
    "Span",
    "SpanExporter",
    "Tracer",
    "check_browser",
    "check_cgroups",
    "check_database",
    "check_disk",
    "check_gateway",
    "check_profiles",
    "collect_audit",
    "collect_cgroups",
    "collect_executions",
    "collect_self_uptime",
    "collect_workspaces",
    "bootstrap_observability",
    "parse_record",
    "bootstrap_observability",
    "run_checks",
]


def bootstrap_observability(settings: Any) -> "Tracer":
    """Wire logging, tracing and log aggregation from typed settings.

    Called once by the API server and the CLI.  Idempotent: repeated calls reuse the existing
    handlers, so importing this from two entry points cannot duplicate log lines.
    """
    from ..core.logging import configure_logging

    observability = settings.observability
    configure_logging(
        level=observability.log_level,
        json_output=observability.log_json,
        log_file=settings.paths.logs / "self.log",
        max_bytes=observability.log_max_bytes,
        backups=observability.log_backups,
    )
    return Tracer(JsonlSpanExporter(settings.paths.logs / "spans.jsonl"))


def __getattr__(name: str) -> Any:  # pragma: no cover - lazy import guard
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
