"""Identifier generation.

Workspace and execution ids appear in filesystem paths, so they are restricted to a conservative
alphabet.  They are also prefixed so an id is self-describing in logs and in `ps` output.
"""

from __future__ import annotations

import re
import secrets
import time

#: Crockford-ish base32 without look-alike characters (no i, l, o, u).
_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"
ID_RE = re.compile(r"^[a-z]{2}-[0-9a-z]{6,32}$")

PREFIX_WORKSPACE = "ws"
PREFIX_EXEC = "ex"
PREFIX_SNAPSHOT = "sn"
PREFIX_ARTIFACT = "ar"
PREFIX_SESSION = "se"


def _encode(number: int, width: int) -> str:
    chars = []
    for _ in range(width):
        number, rem = divmod(number, len(_ALPHABET))
        chars.append(_ALPHABET[rem])
    return "".join(reversed(chars))


def new_id(prefix: str, *, width: int = 12) -> str:
    """Generate a sortable-ish, unguessable id such as ``ws-0k3m9x2p7q4z``."""
    if not re.fullmatch(r"[a-z]{2}", prefix):
        raise ValueError(f"invalid id prefix: {prefix!r}")
    # 6 chars of millisecond-ish time + random tail => lexicographic order tracks creation order.
    stamp = _encode(int(time.time() * 1000) % (len(_ALPHABET) ** 6), 6)
    rand = "".join(secrets.choice(_ALPHABET) for _ in range(max(0, width - 6)))
    return f"{prefix}-{stamp}{rand}"


def is_valid_id(value: object) -> bool:
    return isinstance(value, str) and bool(ID_RE.match(value))


def require_valid_id(value: object, *, what: str = "id") -> str:
    if not is_valid_id(value):
        raise ValueError(f"invalid {what}: {value!r}")
    return str(value)


__all__ = [
    "new_id",
    "is_valid_id",
    "require_valid_id",
    "ID_RE",
    "PREFIX_WORKSPACE",
    "PREFIX_EXEC",
    "PREFIX_SNAPSHOT",
    "PREFIX_ARTIFACT",
    "PREFIX_SESSION",
]
