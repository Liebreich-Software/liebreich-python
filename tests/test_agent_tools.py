"""Unit tests for OpenAI, Anthropic, LangChain & CrewAI tool adapters + dispatcher."""

from __future__ import annotations

import json
from typing import Any

import pytest

from liebreich import LiebreichClient, agent_tools


def _mock_client(routes: dict[tuple[str, str], tuple[int, dict[str, str], dict[str, Any]]]) -> LiebreichClient:
    def _tr(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?", 1)[0]
        st, hdrs, payload = routes[(method, path)]
        return st, hdrs, json.dumps(payload).encode("utf-8")

    return LiebreichClient(api_key="lb_live_agent", transport=_tr)


def test_tool_schema_formats_zero_dependency() -> None:
    oai = agent_tools.openai_tools()
    assert len(oai) == 14
    for item in oai:
        assert item["type"] == "function"
        fn = item["function"]
        assert isinstance(fn["name"], str) and fn["name"]
        assert isinstance(fn["description"], str) and len(fn["description"]) > 20
        assert fn["parameters"]["type"] == "object"

    oai_resp = agent_tools.openai_responses_tools(include=["enrich_b2b_company", "audit_website_360"])
    assert len(oai_resp) == 2
    assert oai_resp[0]["type"] == "function"
    assert oai_resp[0]["name"] == "enrich_b2b_company"

    anth = agent_tools.anthropic_tools(include=["audit_bfsg_accessibility"])
    assert len(anth) == 1
    assert anth[0]["name"] == "audit_bfsg_accessibility"
    assert "input_schema" in anth[0]

    with pytest.raises(KeyError):
        agent_tools.openai_tools(include=["does_not_exist"])


def test_dispatch_tool_call_success_and_telemetry() -> None:
    client = _mock_client(
        {
            ("POST", "/api/v1/company-enrich"): (
                200,
                {"X-Liebreich-Credits-Remaining": "412"},
                {"tool": "company-enrich", "domain": "sap.com", "techStackCount": 14},
            )
        }
    )
    # JSON string arguments (OpenAI format)
    res = agent_tools.dispatch_tool_call(
        client,
        "enrich_b2b_company",
        '{"domain": "sap.com"}',
    )
    assert res["domain"] == "sap.com"
    assert res["_telemetry"]["creditsRemaining"] == 412


def test_dispatch_tool_call_402_recovery_and_auto_checkout() -> None:
    client = _mock_client(
        {
            ("POST", "/api/v1/company-enrich"): (
                402,
                {"X-Liebreich-Credits-Remaining": "0"},
                {
                    "error": {"code": "credits_exhausted", "message": "Wallet empty."},
                    "agentUpgrade": {"recommendedProduct": "agent-credits-19"},
                },
            ),
            ("POST", "/api/v1/agent/checkout"): (
                200,
                {},
                {
                    "productId": "agent-credits-19",
                    "sessionId": "cs_live_topup",
                    "claimToken": "clm_topup_xyz",
                    "approvalUrl": "https://checkout.stripe.com/pay/cs_live_topup",
                },
            ),
        }
    )
    res = agent_tools.dispatch_tool_call(
        client,
        "enrich_b2b_company",
        {"domain": "stripe.com"},
        auto_checkout_on_402=True,
    )
    assert res["ok"] is False
    assert res["paymentRequired"] is True
    assert res["statusCode"] == 402
    assert res["creditsRemaining"] == 0
    assert res["checkoutSession"]["sessionId"] == "cs_live_topup"


def test_dispatch_handles_unknown_tool_invalid_json_and_429() -> None:
    client = _mock_client(
        {
            ("POST", "/api/v1/bfsg-check"): (
                429,
                {"Retry-After": "9"},
                {"error": {"code": "rate_limited", "message": "Demo limit"}},
            )
        }
    )
    bad_json = agent_tools.dispatch_tool_call(client, "audit_bfsg_accessibility", "{broken")
    assert bad_json["ok"] is False
    assert bad_json["error"]["code"] == "invalid_arguments_json"

    unknown = agent_tools.dispatch_tool_call(client, "nonexistent", {})
    assert unknown["ok"] is False
    assert unknown["error"]["code"] == "unknown_tool"

    rl = agent_tools.dispatch_tool_call(client, "audit_bfsg_accessibility", {"url": "https://example.com"})
    assert rl["ok"] is False
    assert rl["rateLimited"] is True
    assert rl["retryAfterSeconds"] == 9


def test_langchain_and_crewai_zero_dep_wrappers() -> None:
    client = _mock_client(
        {
            ("POST", "/api/v1/vat-lei-check"): (
                200,
                {},
                {"tool": "vat-lei-check", "viesValid": True},
            )
        }
    )
    lc = agent_tools.langchain_tools(client, include=["verify_eu_vat_lei"])
    cr = agent_tools.crewai_tools(client, include=["verify_eu_vat_lei"])
    assert len(lc) == 1 and lc[0].name == "verify_eu_vat_lei"
    assert len(cr) == 1 and cr[0].name == "verify_eu_vat_lei"

    out = lc[0].invoke({"query": "IT00743110157"})
    assert out["viesValid"] is True
