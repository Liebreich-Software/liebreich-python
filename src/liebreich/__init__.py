"""Liebreich Software official Python SDK & AI Agent Tool Adapters."""

from __future__ import annotations

from . import agent_tools
from .attestation import (
    AttestationVerification,
    canonical_payload_bytes,
    compute_payload_sha256,
    verify_attestation_offline,
)
from .client import DEFAULT_BASE_URL, LiebreichClient
from .exceptions import (
    LiebreichAuthError,
    LiebreichError,
    LiebreichPaymentRequiredError,
    LiebreichRateLimitError,
    LiebreichValidationError,
    WalletTelemetry,
)

__version__ = "1.0.0"

__all__ = [
    "AttestationVerification",
    "DEFAULT_BASE_URL",
    "LiebreichAuthError",
    "LiebreichClient",
    "LiebreichError",
    "LiebreichPaymentRequiredError",
    "LiebreichRateLimitError",
    "LiebreichValidationError",
    "WalletTelemetry",
    "__version__",
    "agent_tools",
    "canonical_payload_bytes",
    "compute_payload_sha256",
    "verify_attestation_offline",
]
