"""Typed exception hierarchy and wallet telemetry models for the Liebreich Python SDK."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class WalletTelemetry:
    """Snapshot of prepaid agent wallet credit telemetry parsed from response headers."""

    credits_remaining: int | None = None
    status_code: int = 200
    endpoint: str = ""
    retry_after: int | None = None


class LiebreichError(Exception):
    """Base error raised for Liebreich API and transport failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str = "liebreich_error",
        payload: dict[str, Any] | None = None,
        credits_remaining: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.payload = payload or {}
        self.credits_remaining = credits_remaining

    @property
    def agent_upgrade(self) -> dict[str, Any] | None:
        """Return structured agent-commerce upgrade hint when attached by the API."""
        hint = self.payload.get("agentUpgrade")
        return hint if isinstance(hint, dict) else None


class LiebreichPaymentRequiredError(LiebreichError):
    """Raised on HTTP 402 when a prepaid agent wallet has 0 credits remaining."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "credits_exhausted",
        payload: dict[str, Any] | None = None,
        credits_remaining: int | None = 0,
    ) -> None:
        super().__init__(
            message,
            status_code=402,
            code=code,
            payload=payload,
            credits_remaining=credits_remaining if credits_remaining is not None else 0,
        )

    @property
    def recommended_product(self) -> str:
        hint = self.agent_upgrade or {}
        return str(hint.get("recommendedProduct") or "agent-credits-19")

    @property
    def rest_checkout_endpoint(self) -> str:
        hint = self.agent_upgrade or {}
        return str(
            hint.get("restCheckoutEndpoint")
            or "https://liebreichsoftware.com/api/v1/agent/checkout"
        )


class LiebreichRateLimitError(LiebreichError):
    """Raised on HTTP 429 when public (8 req/min) or paid (120 req/min) rate limits trigger."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "rate_limited",
        retry_after: int | None = None,
        payload: dict[str, Any] | None = None,
        credits_remaining: int | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=429,
            code=code,
            payload=payload,
            credits_remaining=credits_remaining,
        )
        self.retry_after = retry_after

    @property
    def recommended_product(self) -> str:
        hint = self.agent_upgrade or {}
        return str(hint.get("recommendedProduct") or "agent-credits-19")

    @property
    def upgrade_url(self) -> str:
        up = self.payload.get("_upgrade")
        if isinstance(up, dict) and isinstance(up.get("credits_checkout_url"), str):
            return up["credits_checkout_url"]
        return "https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=python-sdk"


class LiebreichAuthError(LiebreichError):
    """Raised on HTTP 401/403 when an API key or claim token is invalid or revoked."""


class LiebreichValidationError(LiebreichError):
    """Raised on HTTP 400 or client-side validation failure."""
