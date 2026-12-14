"""Log aggregation: one queryable view over every log stream SELF produces.

SELF writes logs in three places, for three different reasons, and they are not redundant:

* ``var/logs/self.log`` — the control plane's own structured JSONL (what SELF did).
* ``var/logs/<workspace>/ex-<id>.log`` — raw stdout/stderr of each sandboxed command, grouped per
  workspace (what the code did).

This module indexes and streams them together so an operator can answer "what happened around
time T in workspace W" without knowing which file to open.  It does not re-implement logging or
copy bytes between streams; it reads what the emitters already wrote.
"""

from __future__ import annotations

import gzip
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

#: Files larger than this are tailed rather than fully parsed.
MAX_SCAN_BYTES = 8 * 1024 * 1024


@dataclass(slots=True)
class LogRecord:
    ts: str
    level: str
    logger: str
    message: str
    source: str
    event: str | None = None
    workspace: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "level": self.level,
            "logger": self.logger,
            "message": self.message,
            "source": self.source,
            "event": self.event,
            "workspace": self.workspace,
        }


def _open_maybe_gzip(path: Path) -> io.TextIOBase:
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def _iter_lines(path: Path, *, max_bytes: int = MAX_SCAN_BYTES) -> Iterator[str]:
    """Yield lines, tail-limited so one huge log cannot exhaust memory."""
    try:
        size = path.stat().st_size
    except OSError:
        return
    try:
        handle = _open_maybe_gzip(path)
    except OSError:
        return
    with handle:
        if size > max_bytes:
            # Seek near the end for plain files; gzip streams are read but truncated by count.
            if path.suffix != ".gz":
                handle.seek(size - max_bytes)
                handle.readline()  # discard the partial line
        for line in handle:
            yield line


def parse_record(line: str, source: str) -> LogRecord | None:
    """Parse one JSONL log line. Returns ``None`` for non-JSON (raw command output)."""
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    return LogRecord(
        ts=str(payload.get("ts") or payload.get("time") or ""),
        level=str(payload.get("level") or "INFO").upper(),
        logger=str(payload.get("logger") or payload.get("name") or ""),
        message=str(payload.get("msg") or payload.get("message") or ""),
        source=source,
        event=payload.get("event"),
        workspace=payload.get("workspace") or payload.get("workspace_id"),
        raw=payload,
    )


class LogAggregator:
    """Queries the JSONL streams SELF writes without loading them whole."""

    def __init__(self, log_dir: Path) -> None:
        self.log_dir = Path(log_dir)

    # -- discovery ----------------------------------------------------------
    def sources(self) -> list[Path]:
        """Control-plane streams at the top level, plus per-workspace execution streams."""
        found: list[Path] = []
        for pattern in ("*.log", "*.log.1", "*.jsonl", "*.jsonl.1"):
            found.extend(sorted(self.log_dir.glob(pattern)))
        for workspace_dir in sorted(self.log_dir.glob("ws-*")):
            if workspace_dir.is_dir():
                found.extend(sorted(workspace_dir.glob("ex-*.log")))
        return found

    @staticmethod
    def _is_exec_stream(path: Path) -> bool:
        """Execution logs are the raw ones: ``<log_dir>/ws-*/ex-*.log``."""
        return path.parent != path.parent.parent and path.name.startswith("ex-")

    # -- query --------------------------------------------------------------
    def search(
        self,
        *,
        query: str | None = None,
        level: str | None = None,
        source: str | None = None,
        workspace: str | None = None,
        limit: int = 200,
        include_raw: bool = False,
    ) -> list[dict[str, Any]]:
        """Newest-first search across every stream.

        ``include_raw`` surfaces non-JSON command output as records with ``logger="exec"``; it is off
        by default because raw program output can be noisy and may contain arbitrary text.
        """
        pattern = re.compile(query, re.IGNORECASE) if query else None
        wanted_level = level.upper() if level else None
        collected: list[LogRecord] = []

        for path in self.sources():
            if source and source not in path.name:
                continue
            for line in _iter_lines(path):
                record = parse_record(line, path.name)
                if record is None:
                    if include_raw and self._is_exec_stream(path):
                        text = line.rstrip("\n")
                        if not text:
                            continue
                        record = LogRecord(
                            ts="", level="RAW", logger="exec", message=text,
                            source=path.name, workspace=_workspace_from_name(path.name),
                        )
                    else:
                        continue
                if wanted_level and record.level != wanted_level:
                    continue
                if workspace and record.workspace != workspace:
                    continue
                if pattern and not (
                    pattern.search(record.message)
                    or pattern.search(record.event or "")
                    or pattern.search(record.logger)
                ):
                    continue
                collected.append(record)

        collected.sort(key=lambda item: item.ts, reverse=True)
        return [record.as_dict() for record in collected[: max(1, min(limit, 2000))]]

    def tail_exec(self, workspace_id: str, *, limit: int = 200) -> list[str]:
        """Raw tail of a workspace's most recent execution logs."""
        workspace_dir = self.log_dir / workspace_id
        if not workspace_dir.is_dir():
            return []
        candidates = sorted(workspace_dir.glob("ex-*.log"), key=lambda p: p.stat().st_mtime)
        lines: list[str] = []
        for path in candidates[-3:]:
            for line in _iter_lines(path):
                lines.append(line.rstrip("\n"))
        return lines[-limit:]

    def summary(self) -> dict[str, Any]:
        """Per-stream byte counts and level histograms — a cheap 'is anything on fire' view."""
        per_source: list[dict[str, Any]] = []
        levels: dict[str, int] = {}
        for path in self.sources():
            try:
                size = path.stat().st_size
            except OSError:
                continue
            entry = {"name": path.name, "bytes": size, "levels": {}}
            if path.suffix in {".log", ".jsonl", ".1"} or path.suffix == ".gz":
                for line in _iter_lines(path, max_bytes=512 * 1024):
                    record = parse_record(line, path.name)
                    if record is None:
                        continue
                    entry["levels"][record.level] = entry["levels"].get(record.level, 0) + 1
                    levels[record.level] = levels.get(record.level, 0) + 1
            per_source.append(entry)
        return {
            "log_dir": str(self.log_dir),
            "streams": per_source,
            "levels": levels,
            "total_bytes": sum(item["bytes"] for item in per_source),
        }


def _workspace_from_name(name: str) -> str | None:
    match = re.match(r"^(ws-[a-z0-9]+)", name)
    return match.group(1) if match else None


__all__ = ["LogAggregator", "LogRecord", "parse_record", "MAX_SCAN_BYTES"]
