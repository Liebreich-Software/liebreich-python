"""Unit tests for LiebreichClient (all 12+ endpoints, HTTP 402/429, wallet telemetry, claim auto-key)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from liebreich import (
    LiebreichAuthError,
    LiebreichClient,
    LiebreichError,
    LiebreichPaymentRequiredError,
    LiebreichRateLimitError,
    LiebreichValidationError,
    WalletTelemetry,
)


class RecorderTransport:
    def __init__(self, routes: dict[tuple[str, str], tuple[int, dict[str, str], dict[str, Any]]]) -> None:
        self.routes = routes
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, dict[str, str], bytes]:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": body,
                "timeout": timeout,
            }
        )
        # Match by path without query string first, then full path
        path_with_q = url.split("://", 1)[1].split("/", 1)[1]
        path_with_q = "/" + path_with_q
        path_only = path_with_q.split("?", 1)[0]
        entry = self.routes.get((method, path_with_q)) or self.routes.get((method, path_only))
        if entry is None:
            return 404, {}, json.dumps({"error": {"code": "not_found", "message": path_only}}).encode()
        status, resp_headers, payload = entry
        return status, resp_headers, json.dumps(payload).encode("utf-8")


def test_all_core_endpoints_and_headers(tmp_path: Path) -> None:
    telemetry_events: list[WalletTelemetry] = []
    routes = {
        ("GET", "/api/v1/health"): (200, {}, {"status": "ok"}),
        ("POST", "/api/v1/company-enrich"): (200, {"X-Liebreich-Credits-Remaining": "499"}, {"tool": "company-enrich", "domain": "stripe.com"}),
        ("POST", "/api/v1/website-360-check"): (200, {"X-Liebreich-Credits-Remaining": "498"}, {"tool": "website-360-check", "overallScore": 96}),
        ("POST", "/api/v1/bfsg-check"): (200, {"X-Liebreich-Credits-Remaining": "497"}, {"tool": "bfsg-check", "accessibilityScore": 100}),
        ("POST", "/api/v1/dsgvo-check"): (200, {"X-Liebreich-Credits-Remaining": "496"}, {"tool": "dsgvo-check", "privacyScore": 95}),
        ("POST", "/api/v1/nis2-supplier-check"): (200, {"X-Liebreich-Credits-Remaining": "495"}, {"tool": "nis2-supplier-check", "decision": "APPROVE"}),
        ("POST", "/api/v1/domain-audit"): (200, {"X-Liebreich-Credits-Remaining": "494"}, {"tool": "domain-audit"}),
        ("POST", "/api/v1/impressum-check"): (200, {"X-Liebreich-Credits-Remaining": "493"}, {"tool": "impressum-check"}),
        ("POST", "/api/v1/vat-lei-check"): (200, {"X-Liebreich-Credits-Remaining": "492"}, {"tool": "vat-lei-check", "viesValid": True}),
        ("POST", "/api/v1/cve-triage"): (200, {"X-Liebreich-Credits-Remaining": "491"}, {"tool": "cve-triage", "slaTier": "FIX_NOW_24H"}),
        ("POST", "/api/v1/erechnung-check"): (200, {"X-Liebreich-Credits-Remaining": "490"}, {"tool": "erechnung-check", "valid": True}),
        ("GET", "/api/v1/tenders"): (200, {"X-Liebreich-Credits-Remaining": "489"}, {"tool": "tenders", "notices": []}),
        ("GET", "/api/v1/checkout/status"): (200, {}, {"stripeEnabled": True}),
        ("POST", "/api/v1/agent/checkout"): (200, {}, {"sessionId": "cs_test_123456", "claimToken": "clm_abcdef1234", "approvalUrl": "https://checkout.stripe.com/c/pay/test"}),
        ("POST", "/api/v1/verify-attestation"): (200, {}, {"valid": True, "status": "VALID"}),
    }
    tr = RecorderTransport(routes)
    client = LiebreichClient(api_key="lb_live_testkey", on_telemetry=telemetry_events.append, transport=tr)

    assert client.health()["status"] == "ok"
    assert client.enrich_company("stripe.com")["domain"] == "stripe.com"
    assert client.credits_remaining == 499

    assert client.audit_website_360("https://example.com")["overallScore"] == 96
    assert client.audit_bfsg("https://example.com")["accessibilityScore"] == 100
    assert client.audit_gdpr("https://example.com")["privacyScore"] == 95

    client.audit_nis2_supplier("sap.com", vat_or_lei_hint="529900G3SW56SHYNPR95")
    assert json.loads(tr.calls[-1]["body"]) == {"domain": "sap.com|LEI:529900G3SW56SHYNPR95"}

    client.audit_nis2_supplier("sap.com", vat_or_lei_hint="DE143593636")
    assert json.loads(tr.calls[-1]["body"]) == {"domain": "sap.com|VAT:DE143593636"}

    assert client.audit_domain("stripe.com")["tool"] == "domain-audit"
    assert client.extract_impressum("sap.com")["tool"] == "impressum-check"
    assert client.verify_vat_lei("IT00743110157")["viesValid"] is True
    assert client.triage_cve("CVE-2021-44228")["slaTier"] == "FIX_NOW_24H"

    # E-Rechnung string JSON, bytes XML, Path PDF
    assert client.validate_erechnung("<Invoice/>")["valid"] is True
    assert json.loads(tr.calls[-1]["body"]) == {"xml": "<Invoice/>"}

    xml_file = tmp_path / "inv.xml"
    xml_file.write_bytes(b"<?xml version='1.0'?><Invoice/>")
    assert client.validate_erechnung(xml_file)["valid"] is True
    assert tr.calls[-1]["headers"]["Content-Type"] == "application/xml"

    pdf_file = tmp_path / "zugferd.pdf"
    pdf_file.write_bytes(b"%PDF-1.7 dummy")
    assert client.validate_erechnung(pdf_file)["valid"] is True
    assert tr.calls[-1]["headers"]["Content-Type"] == "application/pdf"

    assert client.list_tenders(sector="it-cloud-cyber", country="DE", limit=10)["tool"] == "tenders"
    assert "sector=it-cloud-cyber" in tr.calls[-1]["url"]
    assert "country=DE" in tr.calls[-1]["url"]
    assert client.credits_remaining == 489

    assert client.checkout_status()["stripeEnabled"] is True
    assert client.start_agent_checkout(product_id="agent-credits-19")["sessionId"] == "cs_test_123456"
    assert client.verify_attestation({"tool": "bfsg-check", "proof": {}})["valid"] is True

    # Auth header present on authenticated endpoints, omitted on public health
    assert "Authorization" not in tr.calls[0]["headers"]
    assert tr.calls[1]["headers"]["Authorization"] == "Bearer lb_live_testkey"
    assert len(telemetry_events) == len(tr.calls)


def test_http_402_wallet_exhaustion_and_claim_auto_key_activation() -> None:
    routes = {
        ("POST", "/api/v1/company-enrich"): (
            402,
            {"X-Liebreich-Credits-Remaining": "0"},
            {
                "error": {"code": "credits_exhausted", "message": "Prepaid wallet empty."},
                "agentUpgrade": {
                    "recommendedProduct": "agent-credits-19",
                    "restCheckoutEndpoint": "https://liebreichsoftware.com/api/v1/agent/checkout",
                },
            },
        ),
        ("POST", "/api/v1/agent/claim"): (
            200,
            {"X-Liebreich-Credits-Remaining": "500"},
            {"status": "active", "apiKey": "lb_live_new_activated_key"},
        ),
    }
    tr = RecorderTransport(routes)
    client = LiebreichClient(api_key="lb_live_empty", transport=tr)

    with pytest.raises(LiebreichPaymentRequiredError) as exc_info:
        client.enrich_company("stripe.com")

    err = exc_info.value
    assert err.status_code == 402
    assert err.code == "credits_exhausted"
    assert err.credits_remaining == 0
    assert err.recommended_product == "agent-credits-19"
    assert client.credits_remaining == 0

    claimed = client.claim_agent_purchase("cs_live_1234567890", "clm_token_12345678")
    assert claimed["apiKey"] == "lb_live_new_activated_key"
    assert client.api_key == "lb_live_new_activated_key"
    assert client.credits_remaining == 500


def test_error_mapping_429_401_400_500() -> None:
    routes = {
        ("POST", "/api/v1/bfsg-check"): (
            429,
            {"Retry-After": "12"},
            {"error": {"code": "rate_limited", "message": "Slow down", "retryAfterSeconds": 12}},
        ),
        ("POST", "/api/v1/dsgvo-check"): (
            401,
            {},
            {"error": {"code": "invalid_api_key", "message": "Bad key"}},
        ),
        ("POST", "/api/v1/domain-audit"): (
            400,
            {},
            {"error": {"code": "ssrf_blocked", "message": "Private IP blocked"}},
        ),
        ("POST", "/api/v1/cve-triage"): (
            502,
            {},
            {"error": {"code": "upstream_error", "message": "NVD unavailable"}},
        ),
    }
    client = LiebreichClient(transport=RecorderTransport(routes))

    with pytest.raises(LiebreichRateLimitError) as e429:
        client.audit_bfsg("https://example.com")
    assert e429.value.retry_after == 12

    with pytest.raises(LiebreichAuthError) as e401:
        client.audit_gdpr("https://example.com")
    assert e401.value.status_code == 401

    with pytest.raises(LiebreichValidationError) as e400:
        client.audit_domain("127.0.0.1")
    assert e400.value.code == "ssrf_blocked"

    with pytest.raises(LiebreichError) as e502:
        client.triage_cve("CVE-2021-44228")
    assert e502.value.status_code == 502
