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
from .xrechnung_local import (
    resolve_rule_doc_url,
    validate_file as validate_erechnung_local,
    validate_xml_bytes as validate_erechnung_xml_local,
)
from .exceptions import (
    LiebreichAuthError,
    LiebreichError,
    LiebreichPaymentRequiredError,
    LiebreichRateLimitError,
    LiebreichValidationError,
    WalletTelemetry,
)

__version__ = "1.1.4"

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
    "resolve_rule_doc_url",
    "validate_erechnung_local",
    "validate_erechnung_xml_local",
    "verify_attestation_offline",
]
