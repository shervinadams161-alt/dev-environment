"""Structured JSON logging with secret redaction and size-bounded files.

One JSON object per line:
``{"ts": "...", "level": "INFO", "logger": "self.workspace", "event": "workspace.created",
   "workspace": "ws-…", "duration_ms": 12, ...}``
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import sys
import time
from pathlib import Path
from typing import Any, Mapping

from .redact import default_redactor

_RESERVED = frozenset(
    {"name", "msg", "args", "levelname", "levelno", "pathname", "filename", "module", "exc_info",
     "exc_text", "stack_info", "lineno", "funcName", "created", "msecs", "relativeCreated", "thread",
     "threadName", "processName", "process", "message", "asctime", "taskName"}
)
_configured_path: Path | None = None


class JsonFormatter(logging.Formatter):
    """Formats records as single-line JSON with redaction applied."""

    def __init__(self, *, service: str = "self", version: str = "1.0.0") -> None:
        super().__init__()
        self.service = service
        self.version = version
        self._redactor = default_redactor()

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
            + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "service": self.service,
            "version": self.version,
            "event": getattr(record, "event", record.getMessage()),
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key in _RESERVED or key.startswith("_"):
                continue
            payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        if record.stack_info:
            payload["stack"] = self.formatStack(record.stack_info)
        try:
            safe = self._redactor.data(payload)
            return json.dumps(safe, default=str, separators=(",", ":"), ensure_ascii=False)
        except (TypeError, ValueError):  # pragma: no cover - defensive
            return json.dumps({"ts": payload["ts"], "level": payload["level"],
                               "logger": record.name, "event": "log_serialisation_failed"})


class PlainFormatter(logging.Formatter):
    """Human-friendly fallback used when ``log_json = false``."""

    def __init__(self) -> None:
        super().__init__("%(asctime)s %(levelname)-7s %(name)-28s %(message)s")
        self._redactor = default_redactor()

    def format(self, record: logging.LogRecord) -> str:
        return self._redactor.text(super().format(record))


def configure_logging(
    *,
    level: str = "INFO",
    json_output: bool = True,
    log_file: Path | None = None,
    max_bytes: int = 8 * 1024 * 1024,
    backups: int = 5,
    force: bool = False,
) -> logging.Logger:
    """Configure the ``self`` logger tree.  Idempotent unless ``force`` is set."""
    global _configured_path
    root = logging.getLogger("self")
    if root.handlers and not force and _configured_path == log_file:
        return root

    for handler in list(root.handlers):
        root.removeHandler(handler)
        try:
            handler.close()
        except Exception:  # pragma: no cover
            pass

    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.propagate = False

    formatter: logging.Formatter = JsonFormatter() if json_output else PlainFormatter()

    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(formatter)
    root.addHandler(stream)

    if log_file is not None:
        try:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.handlers.RotatingFileHandler(
                log_file, maxBytes=max_bytes, backupCount=backups, encoding="utf-8", delay=True
            )
            file_handler.setFormatter(formatter)
            root.addHandler(file_handler)
            os.chmod(log_file.parent, 0o750)
        except OSError:  # pragma: no cover - read-only fs
            root.warning("could not open log file", extra={"event": "log.file_unavailable",
                                                           "path": str(log_file)})
    _configured_path = log_file
    return root


def get_logger(name: str) -> logging.Logger:
    """Return a logger under the ``self`` namespace."""
    if name == "self" or name.startswith("self."):
        return logging.getLogger(name)
    return logging.getLogger(f"self.{name}")


#: Attributes that already exist on ``logging.LogRecord``.  Passing any of these in ``extra`` raises
#: ``KeyError: Attempt to overwrite ...
#: the caller changes, and it surfaced only once logging was actually configured.
_RESERVED_LOG_ATTRS = frozenset(
    {
        "args", "asctime", "created", "exc_info", "exc_text", "filename", "funcName",
        "levelname", "levelno", "lineno", "message", "module", "msecs", "msg", "name",
        "pathname", "process", "processName", "relativeCreated", "stack_info",
        "thread", "threadName", "taskName",
    }
)


def log_event(logger: logging.Logger, level: int, event: str, message: str, **fields: Any) -> None:
    """Emit a structured event; ``fields`` become top-level JSON keys.

    Reserved ``LogRecord`` attributes are namespaced as ``field_<name>`` instead of raising.
    A logging call must never be able to take down the operation it is describing — that is exactly
    the kind of failure that only shows up under load, in the code path nobody tests.
    """
    extra: dict[str, Any] = {
        ("field_" + key if key in _RESERVED_LOG_ATTRS else key): value
        for key, value in fields.items()
    }
    extra["event"] = event
    logger.log(level, message, extra=extra)


class LoggedOperation:
    """Context manager timing an operation and logging start/finish (or failure)."""

    def __init__(self, logger: logging.Logger, event: str, message: str,
                 level: int = logging.INFO, **fields: Any) -> None:
        self.logger = logger
        self.event = event
        self.message = message
        self.level = level
        self.fields: Mapping[str, Any] = fields
        self._start = 0.0

    def __enter__(self) -> "LoggedOperation":
        self._start = time.monotonic()
        log_event(self.logger, self.level, f"{self.event}.start", self.message, **self.fields)
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        duration_ms = round((time.monotonic() - self._start) * 1000, 2)
        if exc is not None:
            log_event(
                self.logger,
                logging.ERROR,
                f"{self.event}.failed",
                self.message,
                duration_ms=duration_ms,
                error_type=type(exc).__name__,
                error=str(exc),
                **self.fields,
            )
            return False
        log_event(self.logger, self.level, f"{self.event}.done", self.message,
                  duration_ms=duration_ms, **self.fields)
        return False


__all__ = [
    "configure_logging",
    "get_logger",
    "log_event",
    "LoggedOperation",
    "JsonFormatter",
    "PlainFormatter",
]
