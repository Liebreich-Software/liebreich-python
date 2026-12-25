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
            {"X-Liebreich-Credits-Remaining": "0"},
            json.dumps({"error": {"code": "credits_exhausted", "message": "Empty"}}).encode(),
        )

    client = LiebreichClient(api_key="lb_live_empty", transport=_tr)
    rc = main(["enrich", "stripe.com"], client=client)
    assert rc == 3
    err = capsys.readouterr().err
    assert "402" in err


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
    assert "agent-credits-19" in cap_429.err
    assert "LIEBREICH_API_KEY" in cap_429.err
