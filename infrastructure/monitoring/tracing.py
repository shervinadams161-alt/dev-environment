"""Distributed tracing in the OpenTelemetry *data model*, without the SDK.

The contract this module implements is the one OTel defines, so spans can later be shipped to a real
collector by swapping :class:`SpanExporter` — nothing else in SELF changes.  We do not vendor the
``opentelemetry-sdk`` because it is a large dependency tree for what, here, is structured timing data
that we already store in SQLite and the JSONL logs.

Span ids and trace ids follow the W3C ``traceparent`` format (16/8 hex bytes), so a trace started here
can be correlated with one continued in a different process.

Deliberate limits, stated so nobody assumes more:
  * Spans are **local**; there is no OTLP/gRPC exporter and no sampling policy.
  * No context propagation across the workspace boundary (a sandboxed process cannot reach the
    collector anyway — egress is deny-by-default).
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Mapping

from ..core.logging import get_logger

log = get_logger("monitoring.tracing")


def new_trace_id() -> str:
    """32 lowercase hex chars (W3C trace-id)."""
    return secrets.token_hex(16)


def new_span_id() -> str:
    """16 lowercase hex chars (W3C parent-id)."""
    return secrets.token_hex(8)


#: OTel span status codes.
STATUS_UNSET = "UNSET"
STATUS_OK = "OK"
STATUS_ERROR = "ERROR"


@dataclass(slots=True)
class Span:
    """One timed operation, shaped like an OTel span."""

    name: str
    trace_id: str
    span_id: str
    parent_span_id: str | None
    start_ns: int
    attributes: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    status: str = STATUS_UNSET
    end_ns: int | None = None
    error: str | None = None

    @property
    def duration_ms(self) -> float:
        end = self.end_ns if self.end_ns is not None else time.time_ns()
        return (end - self.start_ns) / 1_000_000

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value

    def add_event(self, name: str, **attributes: Any) -> None:
        self.events.append(
            {"name": name, "time_ns": time.time_ns(), "attributes": dict(attributes)}
        )

    def set_error(self, message: str) -> None:
        self.status = STATUS_ERROR
        self.error = message[:1000]

    def end(self) -> None:
        if self.end_ns is None:
            self.end_ns = time.time_ns()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "start_ns": self.start_ns,
            "end_ns": self.end_ns,
            "duration_ms": round(self.duration_ms, 3),
            "attributes": self.attributes,
            "events": self.events,
            "status": self.status,
            "error": self.error,
        }


class SpanExporter:
    """Writes finished spans as JSONL. The seam a real OTLP exporter would plug into."""

    def export(self, span: Span) -> None:  # pragma: no cover - interface
        raise NotImplementedError


class JsonlSpanExporter(SpanExporter):
    """Appends spans to ``var/logs/spans.jsonl``, rotating by size."""

    def __init__(self, path: Path, *, max_bytes: int = 32 * 1024 * 1024) -> None:
        self.path = Path(path)
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def export(self, span: Span) -> None:
        line = json.dumps(span.to_dict(), separators=(",", ":"), default=str)
        with self._lock:
            try:
                if self.path.exists() and self.path.stat().st_size > self.max_bytes:
                    os.replace(self.path, self.path.with_suffix(".jsonl.1"))
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except OSError as exc:  # pragma: no cover - disk issues must not break requests
                log.warning(
                    "span export failed", extra={"event": "tracing.export_failed", "error": str(exc)}
                )


class NullExporter(SpanExporter):
    """Discards spans (used in tests and when tracing is disabled)."""

    def export(self, span: Span) -> None:
        return None


class Tracer:
    """Creates spans; keeps a thread-local stack so ``with`` blocks nest correctly."""

    def __init__(self, exporter: SpanExporter | None = None, *, enabled: bool = True) -> None:
        self.exporter: SpanExporter = exporter or NullExporter()
        self.enabled = enabled
        self._local = threading.local()

    # -- context ------------------------------------------------------------
    def _stack(self) -> list[Span]:
        stack = getattr(self._local, "stack", None)
        if stack is None:
            stack = []
            self._local.stack = stack
        return stack

    def current(self) -> Span | None:
        stack = self._stack()
        return stack[-1] if stack else None

    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> Span:
        parent = self.current()
        span = Span(
            name=name,
            trace_id=trace_id or (parent.trace_id if parent else new_trace_id()),
            span_id=new_span_id(),
            parent_span_id=parent.span_id if parent else None,
            start_ns=time.time_ns(),
            attributes=dict(attributes or {}),
        )
        return span

    @contextlib.contextmanager
    def span(
        self, name: str, *, attributes: Mapping[str, Any] | None = None
    ) -> Iterator[Span]:
        """Record one span. Exceptions mark the span ERROR and are re-raised unchanged."""
        span = self.start_span(name, attributes=attributes)
        stack = self._stack()
        stack.append(span)
        try:
            yield span
        except Exception as exc:
            span.set_error(f"{type(exc).__name__}: {exc}")
            raise
        except BaseException:
            span.set_error("cancelled")
            raise
        else:
            if span.status == STATUS_UNSET:
                span.status = STATUS_OK
        finally:
            stack.pop()
            span.end()
            if self.enabled:
                self.exporter.export(span)
                log.debug(
                    "span",
                    extra={
                        "event": "trace.span",
                        "span": span.name,
                        "trace_id": span.trace_id,
                        "duration_ms": round(span.duration_ms, 3),
                        "status": span.status,
                    },
                )


__all__ = [
    "JsonlSpanExporter",
    "NullExporter",
    "Span",
    "SpanExporter",
    "Tracer",
    "STATUS_ERROR",
    "STATUS_OK",
    "STATUS_UNSET",
    "new_span_id",
    "new_trace_id",
]
