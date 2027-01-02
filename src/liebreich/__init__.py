"""Liebreich Software official Python SDK, Zero-Egress Pre-Flight CLIs & AI Agent Tool Adapters."""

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
from .mcp_bridge import StdioMcpBridge, run_stdio_mcp_bridge
from .xrechnung_local import (
    build_sarif as build_erechnung_sarif,
    resolve_rule_doc_url,
    validate_directory as validate_erechnung_directory_local,
    validate_file as validate_erechnung_local,
    validate_xml_bytes as validate_erechnung_xml_local,
)
from .zeroci_local import (
    audit_ci_workspace_local,
    build_zeroci_sarif,
    should_fail_zeroci,
)

__version__ = "1.3.1"

__all__ = [
    "AttestationVerification",
    "DEFAULT_BASE_URL",
    "LiebreichAuthError",
    "LiebreichClient",
    "LiebreichError",
    "LiebreichPaymentRequiredError",
    "LiebreichRateLimitError",
    "LiebreichValidationError",
    "StdioMcpBridge",
    "WalletTelemetry",
    "__version__",
    "agent_tools",
    "audit_ci_workspace_local",
    "build_erechnung_sarif",
    "build_zeroci_sarif",
    "canonical_payload_bytes",
    "compute_payload_sha256",
    "resolve_rule_doc_url",
    "run_stdio_mcp_bridge",
    "should_fail_zeroci",
    "validate_erechnung_directory_local",
    "validate_erechnung_local",
    "validate_erechnung_xml_local",
    "verify_attestation_offline",
]
