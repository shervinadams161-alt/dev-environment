"""Error taxonomy.

Every failure raised deliberately by SELF is a `SelfError` subclass carrying a stable machine-readable
``code`` plus optional JSON-serialisable ``details``.  The API layer maps these to HTTP status codes and a
consistent envelope; the CLI prints them without a traceback unless ``--debug`` is set.
"""

from __future__ import annotations

from typing import Any


class SelfError(Exception):
    """Base class for all deliberate SELF failures."""

    code = "self_error"
    http_status = 500
    exit_code = 1

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = {k: v for k, v in details.items() if v is not None}

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message, "details": self.details}}

    def __str__(self) -> str:  # pragma: no cover - trivial
        if self.details:
            return f"{self.message} ({self.details})"
        return self.message


class ConfigError(SelfError):
    code = "config_error"
    http_status = 500
    exit_code = 78  # EX_CONFIG


class ValidationError(SelfError):
    code = "validation_error"
    http_status = 400
    exit_code = 64  # EX_USAGE


class NotFoundError(SelfError):
    code = "not_found"
    http_status = 404
    exit_code = 66  # EX_NOINPUT


class ConflictError(SelfError):
    """Requested transition is illegal in the current state."""

    code = "conflict"
    http_status = 409
    exit_code = 65


class PermissionDeniedError(SelfError):
    code = "permission_denied"
    http_status = 403
    exit_code = 77  # EX_NOPERM


class UnavailableError(SelfError):
    """A capability the environment cannot provide (missing binary, blocked mirror, no KVM…)."""

    code = "unavailable"
    http_status = 503
    exit_code = 69  # EX_UNAVAILABLE


class ResourceExhaustedError(SelfError):
    code = "resource_exhausted"
    http_status = 429
    exit_code = 75  # EX_TEMPFAIL


class SandboxError(SelfError):
    code = "sandbox_error"
    http_status = 500
    exit_code = 70  # EX_SOFTWARE


class ExecutionError(SelfError):
    code = "execution_error"
    http_status = 500


class NetworkPolicyError(SelfError):
    code = "network_policy"
    http_status = 403


class StorageError(SelfError):
    code = "storage_error"
    http_status = 500


__all__ = [
    "SelfError",
    "ConfigError",
    "ValidationError",
    "NotFoundError",
    "ConflictError",
    "PermissionDeniedError",
    "UnavailableError",
    "ResourceExhaustedError",
    "SandboxError",
    "ExecutionError",
    "NetworkPolicyError",
    "StorageError",
]
