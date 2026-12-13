"""Secret redaction.

The single most likely way to leak a credential from this project is a log line, an audit record, or a
captured child-process output.  Everything that can be written out goes through :class:`Redactor`.
"""

from __future__ import annotations

import os
import re
from typing import Any, Iterable, Mapping

#: Environment variable names whose *values* must never be emitted.
SECRET_NAME_RE = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|ACCESS[_-]?KEY|SESSION[_-]?KEY)",
    re.IGNORECASE,
)

#: Values shorter than this are not treated as secrets (avoids redacting "1" or "true").
MIN_SECRET_LEN = 6

#: Patterns for credential-shaped strings embedded in free text.
INLINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),          # GitHub tokens
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),        # GitHub fine-grained PAT
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),                 # OpenAI-style keys
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                    # AWS access key id
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),  # JWT
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(authorization|proxy-authorization)\s*:\s*\S+"),
    re.compile(r"(?i)\b(basic|bearer)\s+[A-Za-z0-9._~+/=-]{12,}"),
)

REDACTED = "[REDACTED]"


class Redactor:
    """Removes known secret values and credential-shaped tokens from arbitrary data."""

    def __init__(self, extra_values: Iterable[str] | None = None) -> None:
        values: set[str] = set(extra_values or ())
        for name, value in os.environ.items():
            if SECRET_NAME_RE.search(name) and value and len(value) >= MIN_SECRET_LEN:
                values.add(value)
        # Longest first so a token that contains another token is fully replaced.
        self._values: list[str] = sorted((v for v in values if v), key=len, reverse=True)

    # -- primitives ---------------------------------------------------------
    def text(self, value: str) -> str:
        """Redact a single string."""
        if not value:
            return value
        out = value
        for secret in self._values:
            if secret in out:
                out = out.replace(secret, REDACTED)
        for pattern in INLINE_PATTERNS:
            out = pattern.sub(REDACTED, out)
        return out

    def data(self, value: Any, _depth: int = 0) -> Any:
        """Recursively redact ``str`` leaves of lists/dicts; other types pass through."""
        if _depth > 12:  # cycle guard
            return REDACTED
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, Mapping):
            return {k: self.data(v, _depth + 1) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.data(v, _depth + 1) for v in value]
        if isinstance(value, (set, frozenset)):
            return [self.data(v, _depth + 1) for v in value]
        if isinstance(value, (bytes, bytearray)):
            try:
                return self.text(bytes(value).decode("utf-8", "replace"))
            except Exception:  # pragma: no cover - defensive
                return REDACTED
        return value

    def argv(self, argv: Iterable[str]) -> list[str]:
        """Redact command lines, including ``--token=value`` style arguments."""
        out: list[str] = []
        for item in argv:
            redacted = self.text(str(item))
            if "=" in redacted:
                key, _, val = redacted.partition("=")
                if SECRET_NAME_RE.search(key) and val:
                    redacted = f"{key}={REDACTED}"
            out.append(redacted)
        return out


_default: Redactor | None = None


def default_redactor() -> Redactor:
    """Process-wide redactor seeded from the environment (cached)."""
    global _default
    if _default is None:
        _default = Redactor()
    return _default


def redact(value: Any) -> Any:
    """Convenience wrapper around the process-wide redactor."""
    return default_redactor().data(value)


def looks_secret_name(name: str) -> bool:
    return bool(SECRET_NAME_RE.search(name))
