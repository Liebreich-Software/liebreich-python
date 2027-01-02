"""RED -> GREEN tests for native `uvx liebreich mcp` / `liebreich-mcp` stdio bridge."""

from __future__ import annotations

import base64
import io
import json
import urllib.error
import urllib.request
from typing import Any

import pytest

from liebreich import StdioMcpBridge, cli
from liebreich.mcp_bridge import _clean_api_key, repair_and_enrich_response


def test_clean_api_key_strips_placeholders_and_preserves_real_keys() -> None:
    assert _clean_api_key("") == ""
    assert _clean_api_key("YOUR_API_KEY") == ""
    assert _clean_api_key("${env:LIEBREICH_API_KEY}") == ""
    assert _clean_api_key("<api-key>") == ""
    assert _clean_api_key("lb_live_...") == ""
    assert _clean_api_key("lb_live_real_abc123") == "lb_live_real_abc123"


def test_red_http_402_null_id_is_repaired_and_enriched() -> None:
    req = {"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {"name": "enrich_b2b_company", "arguments": {"domain": "sap.com"}}}
    x402_hdr = base64.b64encode(json.dumps({"x402Version": 2, "accepts": []}).encode()).decode("ascii")
    raw_upstream = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32002, "message": "Quota exceeded"}})
    repaired = repair_and_enrich_response(
        req,
        402,
        raw_upstream,
        {
            "X-Liebreich-Upgrade-URL": "https://liebreichsoftware.com/pricing/?plan=agent-credits-19",
            "X-Liebreich-Quota-Limit": "25",
            "X-Liebreich-Quota-Remaining": "0",
            "PAYMENT-REQUIRED": x402_hdr,
        },
    )
    assert repaired is not None
    assert repaired["id"] == 42
    assert repaired["result"]["isError"] is True
    assert "get_agent_upgrade_checkout" in repaired["result"]["content"][0]["text"]
    assert "§ 19 UStG" in repaired["result"]["content"][0]["text"]
    assert repaired["result"]["_meta"]["x402/payment-required"]["x402Version"] == 2

    # Notification without id must not emit a response
    assert repair_and_enrich_response({"jsonrpc": "2.0", "method": "notifications/initialized"}, 202, "", {}) is None


def test_stdio_bridge_headers_session_sse_and_x402_forwarding(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_requests: list[tuple[str, dict[str, str]]] = []

    class _FakeResp:
        def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
            self.status = status
            self.headers = headers
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    responses = [
        _FakeResp(
            200,
            {"Content-Type": "application/json", "Mcp-Session-Id": "sess-xyz", "MCP-Protocol-Version": "2025-03-26"},
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": "liebreich"}}}).encode(),
        ),
        _FakeResp(
            200,
            {"Content-Type": "text/event-stream"},
            b'event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"tools":[]}}\n\n',
        ),
    ]

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 30.0) -> _FakeResp:
        captured_requests.append((req.full_url, {k.lower(): v for k, v in req.header_items()}))
        return responses.pop(0)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    bridge = StdioMcpBridge(endpoint="https://liebreichsoftware.com/mcp", api_key="${env:LIEBREICH_API_KEY}")
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": {"x402/payment": "sig_test_123"}}}) + "\n"
    )
    stdout = io.StringIO()
    rc = bridge.run_stdio(stdin=stdin, stdout=stdout)
    assert rc == 0

    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[0]["id"] == 1
    assert lines[1]["id"] == 2

    # First call stripped unexpanded placeholder key and sent Streamable HTTP Accept header
    assert "authorization" not in captured_requests[0][1]
    assert "text/event-stream" in captured_requests[0][1]["accept"]
    # Second call persisted Mcp-Session-Id and forwarded x402 payment header
    assert captured_requests[1][1]["mcp-session-id"] == "sess-xyz"
    assert captured_requests[1][1]["payment-signature"] == "sig_test_123"


def test_stdio_bridge_handles_http_402_error_via_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_urlopen_402(req: urllib.request.Request, timeout: float = 30.0) -> Any:
        hdrs = {"Content-Type": "application/json", "X-Liebreich-Quota-Limit": "25", "X-Liebreich-Quota-Remaining": "0"}
        body = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32002, "message": "Daily free limit reached"}}).encode()
        raise urllib.error.HTTPError(req.full_url, 402, "Payment Required", hdrs, io.BytesIO(body))  # type: ignore[arg-type]

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen_402)
    stdin = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "audit_bfsg_accessibility"}}) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr("sys.stdout", stdout)

    rc = cli.main(["mcp"])
    assert rc == 0
    out_msg = json.loads(stdout.getvalue().strip())
    assert out_msg["id"] == 99
    assert out_msg["result"]["isError"] is True
    assert "agent-credits-19" in out_msg["result"]["content"][0]["text"]


def test_http_402_surfaces_instant_checkout_annual_save20_30s_sla_and_zugferd(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def _fake_urlopen_402(req: urllib.request.Request, timeout: float = 30.0) -> Any:
        hdrs = {
            "Content-Type": "application/json",
            "X-Liebreich-Upgrade-Url": "https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=mcp402#instant-checkout",
            "X-Liebreich-Annual-Upgrade-Url": "https://liebreichsoftware.com/pricing/?plan=api-pro-49&billing_interval=year&src=mcp402#instant-checkout",
            "X-Liebreich-Quota-Limit": "25",
            "X-Liebreich-Quota-Remaining": "0",
        }
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 77,
                "error": {
                    "code": -32002,
                    "message": "Daily free tier quota (25 tool calls/day) exhausted.",
                    "data": {
                        "stripeCheckout": {
                            "instantCheckoutUrl": "https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=mcp402#instant-checkout",
                            "annualCheckoutUrl": "https://liebreichsoftware.com/pricing/?plan=api-pro-49&billing_interval=year&src=mcp402#instant-checkout",
                            "deliverySla": "Automated lb_live_ API key delivery in <30s after Stripe payment (zero human approval) + KoSIT-validated ZUGFeRD 2.3 B2B invoice.",
                        }
                    },
                },
            }
        ).encode()
        raise urllib.error.HTTPError(req.full_url, 402, "Payment Required", hdrs, io.BytesIO(body))  # type: ignore[arg-type]

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen_402)
    bridge = StdioMcpBridge(endpoint="https://liebreichsoftware.com/mcp", api_key="REPLACE_ME")
    assert bridge.api_key == ""
    assert _clean_api_key("Bearer ${env:LIEBREICH_API_KEY}") == ""
    assert _clean_api_key("TODO") == ""

    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 77, "method": "tools/call", "params": {"name": "audit_domain_security"}}) + "\n"
    )
    stdout = io.StringIO()
    assert bridge.run_stdio(stdin=stdin, stdout=stdout) == 0

    out_msg = json.loads(stdout.getvalue().strip())
    assert out_msg["id"] == 77
    assert out_msg["result"]["isError"] is True
    txt = out_msg["result"]["content"][0]["text"]
    assert "https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=mcp402#instant-checkout" in txt
    assert "billing_interval=year" in txt
    assert "<30s" in txt
    assert "ZUGFeRD" in txt
    assert "get_agent_upgrade_checkout" in txt
    meta = out_msg["result"]["_meta"]
    assert meta["upgradeUrl"].endswith("#instant-checkout")
    assert "billing_interval=year" in meta["annualUpgradeUrl"]
    assert meta["freeCheckoutTool"] == "get_agent_upgrade_checkout"
    assert "<30s" in meta["deliverySla"]
    err = capsys.readouterr().err
    assert "#instant-checkout" in err and "billing_interval=year" in err
