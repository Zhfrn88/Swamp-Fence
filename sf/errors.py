"""Typed exceptions enforcing Swamp Fence safety, scope, and proof-gate invariants."""

from __future__ import annotations


class SwampFenceError(Exception):
    """Base exception for all Swamp Fence framework errors."""


class ScopeViolationError(SwampFenceError):
    """Raised when any network operation targets a non-loopback or unauthorized endpoint."""


class LabError(SwampFenceError):
    """Raised when Docker lab provisioning, WP-CLI execution, or container health fails."""


class ResetFailedError(LabError):
    """Raised when baseline database or filesystem restoration fails post-reset verification."""


class TelemetryError(SwampFenceError):
    """Raised when MU-plugin white-box telemetry is missing, malformed, or tampered with."""


class InvariantViolationError(SwampFenceError):
    """Raised when code attempts an illegal state transition without deterministic oracle proof."""
