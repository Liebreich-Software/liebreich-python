"""Unit tests for the `liebreich` CLI."""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from liebreich import LiebreichClient, compute_payload_sha256
from liebreich.attestation import b64url_encode, build_signing_input
from liebreich.cli import ERECHNUNG_FIX_HINT, main


def test_cli_tools_schema_openai_and_anthropic(capsys) -> None:
    rc = main(["tools-schema", "--format", "openai"])
    assert rc == 0
    oai = json.loads(capsys.readouterr().out)
    assert len(oai) == 14
    assert oai[0]["type"] == "function"

    rc2 = main(["tools-schema", "--format", "anthropic"])
    assert rc2 == 0
    anth = json.loads(capsys.readouterr().out)
    assert len(anth) == 14
    assert "input_schema" in anth[0]


def test_cli_enrich_and_offline_verify_valid_vs_tampered(tmp_path: Path, capsys) -> None:
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kid = "lb-ed25519-clitest"
    jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64url_encode(pub_raw)}]}
    report = {"tool": "company-enrich", "domain": "stripe.com", "companyProfile": {"name": "Stripe"}}
    ts = "2026-11-29T12:00:00Z"
    digest = compute_payload_sha256(report)
    report["proof"] = {
        "alg": "Ed25519",
        "kid": kid,
        "issuedAtIso": ts,
        "payloadSha256": digest,
        "signatureB64u": b64url_encode(priv.sign(build_signing_input(kid, ts, digest))),
    }

    report_path = tmp_path / "report.json"
    jwks_path = tmp_path / "jwks.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    jwks_path.write_text(json.dumps(jwks), encoding="utf-8")

    # Valid offline verification returns exit code 0
    rc_ok = main(["--json", "verify", str(report_path), "--jwks", str(jwks_path)])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["valid"] is True

    # Tampered file returns exit code 1
    report["companyProfile"]["name"] = "Tampered Corp"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    rc_bad = main(["--json", "verify", str(report_path), "--jwks", str(jwks_path)])
    assert rc_bad == 1
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["valid"] is False
    assert out_bad["status"] == "TAMPERED"


def test_cli_402_returns_exit_code_3(capsys) -> None:
    def _tr(method, url, headers, body, timeout):
        return (
            402,
            {
                "X-Liebreich-Credits-Remaining": "0",
                "X-Liebreich-Upgrade-Url": "https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=mcp402#instant-checkout",
                "X-Liebreich-Annual-Upgrade-Url": "https://liebreichsoftware.com/pricing/?plan=api-pro-49&billing_interval=year&src=mcp402#instant-checkout",
            },
            json.dumps({"error": {"code": "credits_exhausted", "message": "Empty"}}).encode(),
        )

    client = LiebreichClient(api_key="lb_live_empty", transport=_tr)
    rc = main(["enrich", "stripe.com"], client=client)
    assert rc == 3
    err = capsys.readouterr().err
    assert "402" in err
    assert "#instant-checkout" in err
    assert "billing_interval=year" in err
    assert "<30s" in err
    assert "ZUGFeRD" in err
    assert "lb_live_" not in err


def test_client_strips_unexpanded_placeholder_api_key() -> None:
    seen: list[dict[str, str]] = []

    def _tr(method, url, headers, body, timeout):
        seen.append(dict(headers))
        return (200, {}, json.dumps({"ok": True}).encode())

    c = LiebreichClient(api_key="${env:LIEBREICH_API_KEY}", transport=_tr)
    assert c.api_key == ""
    c.enrich_company("example.com")
    assert "Authorization" not in seen[0]
    assert "X-API-Key" not in seen[0]


def test_cli_erechnung_red_failure_hint_on_stderr_preserves_json_stdout(tmp_path: Path, capsys) -> None:
    invoice = tmp_path / "invalid.xml"
    invoice.write_text("<Invoice><ID>INV-RED</ID></Invoice>", encoding="utf-8")

    def _tr(method, url, headers, body, timeout):
        assert url.endswith("/api/v1/erechnung-check")
        return (
            200,
            {},
            json.dumps(
                {
                    "validEn16931": False,
                    "complianceStatus": "INVALID",
                    "profile": "XRechnung 3.0",
                    "score": 0,
                    "findings": [{"ruleId": "BR-DE-01", "severity": "critical", "title": "Missing buyer reference"}],
                }
            ).encode(),
        )

    client = LiebreichClient(transport=_tr)
    rc = main(["--json", "erechnung", str(invoice)], client=client)
    captured = capsys.readouterr()

    assert rc == 0
    payload = json.loads(captured.out)
    assert payload["validEn16931"] is False
    assert ERECHNUNG_FIX_HINT not in captured.out
    assert ERECHNUNG_FIX_HINT in captured.err


def test_cli_erechnung_green_pass_has_no_hint(tmp_path: Path, capsys) -> None:
    invoice = tmp_path / "valid.xml"
    invoice.write_text("<Invoice><ID>INV-GREEN</ID></Invoice>", encoding="utf-8")

    def _tr(method, url, headers, body, timeout):
        return (200, {}, json.dumps({"validEn16931": True, "complianceStatus": "VALID", "profile": "XRechnung 3.0", "score": 100, "findings": []}).encode())

    client = LiebreichClient(transport=_tr)
    rc = main(["erechnung", str(invoice)], client=client)
    captured = capsys.readouterr()

    assert rc == 0
    assert ERECHNUNG_FIX_HINT not in captured.out
    assert ERECHNUNG_FIX_HINT not in captured.err


def test_cli_erechnung_check_alias_and_429_upgrade_hint(tmp_path: Path, capsys) -> None:
    invoice = tmp_path / "invalid_alias.xml"
    invoice.write_text("<Invoice><ID>INV-RED</ID></Invoice>", encoding="utf-8")

    def _tr_ok(method, url, headers, body, timeout):
        assert url.endswith("/api/v1/erechnung-check")
        assert headers.get("X-API-Key") == "lb_live_alias_test"
        return (200, {}, json.dumps({"validEn16931": False, "score": 0, "findings": [{"ruleId": "BR-DE-15"}]}).encode())

    rc = main(["--json", "erechnung-check", str(invoice)], client=LiebreichClient(api_key="lb_live_alias_test", transport=_tr_ok))
    cap = capsys.readouterr()
    assert rc == 0
    assert ERECHNUNG_FIX_HINT in cap.err

    def _tr_429(method, url, headers, body, timeout):
        return (
            429,
            {"Retry-After": "12"},
            json.dumps(
                {
                    "error": {"code": "rate_limited", "message": "Public demo limit exceeded"},
                    "_upgrade": {"credits_checkout_url": "https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=mcp"},
                }
            ).encode(),
        )

    rc_429 = main(["enrich", "stripe.com"], client=LiebreichClient(transport=_tr_429))
    cap_429 = capsys.readouterr()
    assert rc_429 == 4
    first_line = cap_429.err.splitlines()[0]
    assert "Retry-After: 12s" in first_line
    assert "export LIEBREICH_API_KEY" not in cap_429.err
    assert "lb_live_" not in cap_429.err
    assert "approvalUrl" in cap_429.err
    assert "claim_agent_purchase(session_id, claim_token)" in cap_429.err


def test_cli_no_key_default_and_429_without_retry_after(monkeypatch, capsys) -> None:
    monkeypatch.delenv("LIEBREICH_API_KEY", raising=False)
    seen_headers: list[dict[str, str]] = []

    def _tr_ok(method, url, headers, body, timeout):
        seen_headers.append(dict(headers))
        return (200, {}, json.dumps({"tool": "company-enrich", "domain": "example.com"}).encode())

    client = LiebreichClient(transport=_tr_ok)
    assert client.api_key == ""
    rc = main(["--json", "enrich", "example.com"], client=client)
    assert rc == 0
    assert "Authorization" not in seen_headers[0]
    assert "X-API-Key" not in seen_headers[0]
    capsys.readouterr()

    def _tr_429_no_header(method, url, headers, body, timeout):
        return (
            429,
            {},
            json.dumps({"error": {"code": "busy", "message": "Workers busy"}}).encode(),
        )

    rc_429 = main(["audit", "https://example.com"], client=LiebreichClient(transport=_tr_429_no_header))
    err = capsys.readouterr().err
    assert rc_429 == 4
    assert err.splitlines()[0].startswith("Retry-After:")
    assert "export LIEBREICH_API_KEY" not in err
    assert "lb_live_" not in err


def test_cli_wallet_and_claim_awaiting_payment_vs_active(capsys) -> None:
    def _tr_checkout(method, url, headers, body, timeout):
        return (
            200,
            {},
            json.dumps(
                {
                    "productId": "agent-credits-19",
                    "productName": "Prepaid Wallet",
                    "amountEur": 19,
                    "approvalUrl": "https://checkout.stripe.com/c/pay/real_session_abc",
                    "sessionId": "cs_test_exact_123",
                    "claimToken": "clm_exact_456",
                }
            ).encode(),
        )

    rc_wal = main(["wallet", "agent-credits-19"], client=LiebreichClient(transport=_tr_checkout))
    wal_out = capsys.readouterr().out
    assert rc_wal == 0
    assert "https://checkout.stripe.com/c/pay/real_session_abc" in wal_out
    assert "liebreich claim cs_test_exact_123 clm_exact_456" in wal_out
    assert "export LIEBREICH_API_KEY" not in wal_out
    assert "lb_live_" not in wal_out

    def _tr_pending(method, url, headers, body, timeout):
        return (200, {}, json.dumps({"status": "awaiting_payment"}).encode())

    c_pending = LiebreichClient(transport=_tr_pending)
    rc_pending = main(["claim", "cs_test_exact_123", "clm_exact_456"], client=c_pending)
    pend_out = capsys.readouterr().out
    assert rc_pending == 0
    assert "awaiting_payment" in pend_out
    assert "ACTIVE" not in pend_out
    assert c_pending.api_key == ""

    def _tr_active(method, url, headers, body, timeout):
        return (200, {}, json.dumps({"status": "active", "apiKey": "lb_live_secret_do_not_print"}).encode())

    c_active = LiebreichClient(transport=_tr_active)
    rc_act = main(["claim", "cs_test_exact_123", "clm_exact_456"], client=c_active)
    act_out = capsys.readouterr().out
    assert rc_act == 0
    assert "ACTIVE" in act_out
    assert c_active.api_key == "lb_live_secret_do_not_print"
    assert "lb_live_secret_do_not_print" not in act_out
    assert "export LIEBREICH_API_KEY" not in act_out


def test_readme_has_no_dummy_key_exports() -> None:
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    assert 'export LIEBREICH_API_KEY="lb_live_' not in readme
    assert "cs_live_..." not in readme
    assert "clm_..." not in readme
    assert "lb_live_existing_key" not in readme
    assert "awaiting_payment" in readme
    assert "Retry-After" in readme
    assert "kosit-xrechnung-2027-validator-benchmark" in readme
    assert "2,000" in readme
    assert "470.40" in readme
    assert "15` Tools" in readme
    assert "v1.3.3" in readme


def test_mcp_bridge_enriches_erechnung_and_respects_no_hints(monkeypatch) -> None:
    from liebreich.mcp_bridge import repair_and_enrich_response
    req = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "validate_erechnung_xml", "arguments": {}}}
    red_body = json.dumps({"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": "x"}], "structuredContent": {"validEn16931": False}}})
    green_body = json.dumps({"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": "ok"}], "structuredContent": {"validEn16931": True}}})
    monkeypatch.delenv("LIEBREICH_NO_HINTS", raising=False)
    r_red = repair_and_enrich_response(req, 200, red_body, {})
    assert r_red is not None and len(r_red["result"]["content"]) == 2
    assert r_red["result"]["_meta"]["engine"] == "hosted-mcp-bridge"
    r_green = repair_and_enrich_response(req, 200, green_body, {})
    assert r_green is not None and len(r_green["result"]["content"]) == 1
    assert r_green["result"]["_meta"]["hostedCertification"]["prepaidUrl"].startswith("https://liebreichsoftware.com/pricing/")
    monkeypatch.setenv("LIEBREICH_NO_HINTS", "1")
    r_quiet = repair_and_enrich_response(req, 200, red_body, {})
    assert r_quiet is not None and "_meta" not in r_quiet["result"] and len(r_quiet["result"]["content"]) == 1
