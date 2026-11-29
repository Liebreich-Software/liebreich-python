"""Zero-dependency AI Agent Tool Definitions & Dispatcher for OpenAI, Anthropic, LangChain & CrewAI.

Works out-of-the-box with Python stdlib only:
- `openai_tools()` -> OpenAI Chat Completions / Function Calling format (`{"type": "function", "function": ...}`)
- `openai_responses_tools()` -> OpenAI Responses API / OpenAI Agents SDK flat format
- `anthropic_tools()` -> Anthropic Claude Tool Use format (`{"name": ..., "input_schema": ...}`)
- `langchain_tools(client)` -> Real `langchain_core.tools.StructuredTool` when installed, else zero-dep `AgentTool`
- `crewai_tools(client)` -> Real CrewAI `BaseTool` when installed, else zero-dep `AgentTool`
- `dispatch_tool_call(client, name, arguments)` -> Executes tool calls cleanly with structured
  `HTTP 402` wallet-topup & `HTTP 429` rate-limit recovery payloads (never crashes the agent loop!).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from .client import LiebreichClient
from .exceptions import (
    LiebreichError,
    LiebreichPaymentRequiredError,
    LiebreichRateLimitError,
)


@dataclass(frozen=True)
class ToolSpec:
    """Canonical framework-agnostic JSON-Schema tool specification."""

    name: str
    description: str
    parameters: dict[str, Any]


TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="enrich_b2b_company",
        description=(
            "Enrich any global B2B corporate domain in one deterministic call: "
            "up to 75 web/DNS/TLS technology fingerprints (typical sites return 5-20), mail provider & DMARC posture, "
            "legal name, GLEIF LEI & EU VIES VAT, executives/B2B contacts, plus live Greenhouse/Lever/Ashby/SmartRecruiters "
            "open roles and hiring intent. Includes an Ed25519 cryptographic attestation proof."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["domain"],
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Public corporate domain name (e.g. 'stripe.com', 'sap.com').",
                }
            },
        },
    ),
    ToolSpec(
        name="audit_website_360",
        description=(
            "Run a 4-pillar 360-degree EU website legal & security audit combining GDPR/TDDDG cookies & remote "
            "Google Fonts, WCAG 2.2 AA / EAA / BFSG accessibility, § 5 DDG Impressum extraction, and SPF/DMARC/TLS "
            "cyber hygiene. Returns 0-100 overall score, per-pillar breakdown, and Ed25519 attestation proof."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["url"],
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Public HTTP/HTTPS webpage URL or domain (e.g. 'https://example.com').",
                }
            },
        },
    ),
    ToolSpec(
        name="audit_bfsg_accessibility",
        description=(
            "Audit a public webpage against 26 deterministic WCAG 2.2 AA, EN 301 549, and German BFSG (§ 14) "
            "accessibility rules (contrast math, labels, headings, ARIA landmarks, alt text, statement link). "
            "Returns score (0-100), copy-paste HTML fixes, and Ed25519 proof."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["url"],
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Public HTTP/HTTPS webpage URL or domain to audit.",
                }
            },
        },
    ),
    ToolSpec(
        name="audit_gdpr_dsgvo_trackers",
        description=(
            "Audit a public webpage for EU GDPR / German DSGVO & § 25 TDDDG ePrivacy violations: pre-consent "
            "Set-Cookie headers, remote Google Fonts / Adobe Typekit IP leaks, eager US trackers without CMP, "
            "and missing legal links. Returns privacyScore (0-100) and Ed25519 proof."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["url"],
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Public HTTP/HTTPS webpage URL or domain to scan.",
                }
            },
        },
    ),
    ToolSpec(
        name="audit_nis2_supplier",
        description=(
            "Generate a deterministic 4-layer EU NIS2 (§ 30 BSIG) & EU DORA supplier KYB + cyber risk dossier "
            "combining DNS/SPF/DMARC/TLS, DACH legal imprint, EU VIES VAT, and GLEIF LEI with Ed25519 proof."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["domain"],
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Public supplier domain name (e.g. 'deutsche-boerse.com').",
                },
                "vat_or_lei_hint": {
                    "type": "string",
                    "description": "Optional EU VAT ID (e.g. 'DE143593636') or 20-char ISO 17442 LEI.",
                },
            },
        },
    ),
    ToolSpec(
        name="audit_domain_security",
        description=(
            "Run a live non-intrusive domain cyber audit covering RDAP registration age, SPF 10-lookup check, "
            "DMARC enforcement, CAA, TLS expiry/version, HTTP security headers, security.txt & 75+ tech signals."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["domain"],
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Public domain name (e.g. 'stripe.com').",
                }
            },
        },
    ),
    ToolSpec(
        name="extract_dach_impressum",
        description=(
            "Extract structured German, Austrian, or Swiss Impressum (§ 5 DDG / ECG) legal notice data: "
            "legal name, managing directors (Geschäftsführer), VAT ID, commercial register (HRB/HRA), and contacts."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["domain"],
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Public DACH corporate domain name.",
                }
            },
        },
    ),
    ToolSpec(
        name="verify_eu_vat_lei",
        description=(
            "Verify an EU VAT ID via official European Commission VIES REST API (§ 6a UStG) or a 20-character "
            "ISO 17442 Legal Entity Identifier (LEI) via official GLEIF v1 registry (EU DORA Register of Information)."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["query"],
            "properties": {
                "query": {
                    "type": "string",
                    "description": "EU VAT ID (e.g. 'IT00743110157') or 20-character LEI (e.g. '529900G3SW56SHYNPR95').",
                }
            },
        },
    ),
    ToolSpec(
        name="triage_cve_kev_epss",
        description=(
            "Enrich a CVE identifier against CISA KEV, FIRST.org EPSS 30-day exploit probability, and NIST NVD CVSS "
            "to compute a deterministic patch SLA tier (FIX_NOW_24H, FIX_7D, FIX_30D, or MONITOR)."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["cve_id"],
            "properties": {
                "cve_id": {
                    "type": "string",
                    "description": "Standard CVE identifier (e.g. 'CVE-2021-44228').",
                }
            },
        },
    ),
    ToolSpec(
        name="validate_erechnung_xml",
        description=(
            "Deterministically validate German/EU XRechnung 3.0 (UBL 2.1 / CII) or ZUGFeRD/Factur-X XML e-invoices "
            "in RAM against EN 16931 & BR-DE rules, IBAN Mod-97 checksums, and BR-CO-15 arithmetic with Ed25519 proof."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["xml"],
            "properties": {
                "xml": {
                    "type": "string",
                    "description": "Raw XRechnung UBL 2.1 or CII CrossIndustryInvoice XML string.",
                }
            },
        },
    ),
    ToolSpec(
        name="list_eu_tenders",
        description=(
            "Search live pan-EU TED v3 & German DÖE public procurement tenders filtered by sector, keyword, or country."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": [],
            "properties": {
                "sector": {"type": "string", "description": "Optional sector slug (e.g. 'it-cloud-cyber')."},
                "q": {"type": "string", "description": "Optional search keyword or CPV prefix."},
                "country": {"type": "string", "description": "Optional 2-letter ISO country code (e.g. 'DE')."},
                "limit": {"type": "integer", "description": "Max tenders to return (1-200, default 20)."},
            },
        },
    ),
    ToolSpec(
        name="verify_attestation",
        description=(
            "Cryptographically verify a signed Liebreich Ed25519 proof-carrying JSON report and detect any tampering."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["document"],
            "properties": {
                "document": {
                    "type": "object",
                    "description": "Full signed Liebreich JSON report containing the `proof` block.",
                },
                "offline": {
                    "type": "boolean",
                    "description": "If true, verify locally via JWKS (requires `cryptography`). Default false.",
                },
            },
        },
    ),
    ToolSpec(
        name="start_agent_checkout",
        description=(
            "Headless Agent Commerce (Step 1/2): Create a 1-tap Stripe approval link (€19 = 500 prepaid Pro calls "
            "at 120 req/min, never expires, zero subscription) and cryptographic `claimToken`."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": [],
            "properties": {
                "product_id": {
                    "type": "string",
                    "description": "Product ID (default: 'agent-credits-19'; also 'api-pro-49', 'quick-fix-39', etc.).",
                },
                "target": {"type": "string", "description": "Optional target URL/domain for deliverable packs."},
                "email": {"type": "string", "description": "Optional buyer email."},
                "company": {"type": "string", "description": "Optional organization or agent name."},
            },
        },
    ),
    ToolSpec(
        name="claim_agent_purchase",
        description=(
            "Headless Agent Commerce (Step 2/2): Exchange paid `session_id` + `claim_token` for a live `lb_live_...` "
            "Bearer API key directly in memory (auto-activated on the SDK client)."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["session_id", "claim_token"],
            "properties": {
                "session_id": {"type": "string", "description": "Stripe Checkout session ID from start_agent_checkout."},
                "claim_token": {"type": "string", "description": "Cryptographic claim token (`clm_...`)."},
            },
        },
    ),
)

TOOL_SPEC_BY_NAME: dict[str, ToolSpec] = {spec.name: spec for spec in TOOL_SPECS}


def _select_specs(include: Sequence[str] | None) -> list[ToolSpec]:
    if include is None:
        return list(TOOL_SPECS)
    selected: list[ToolSpec] = []
    for name in include:
        if name not in TOOL_SPEC_BY_NAME:
            raise KeyError(f"Unknown Liebreich tool '{name}'. Known: {', '.join(TOOL_SPEC_BY_NAME)}")
        selected.append(TOOL_SPEC_BY_NAME[name])
    return selected


def openai_tools(include: Sequence[str] | None = None) -> list[dict[str, Any]]:
    """Return OpenAI Chat Completions Function Calling tool definitions."""
    return [
        {
            "type": "function",
            "function": {
                "name": spec.name,
                "description": spec.description,
                "parameters": spec.parameters,
            },
        }
        for spec in _select_specs(include)
    ]


def openai_responses_tools(include: Sequence[str] | None = None) -> list[dict[str, Any]]:
    """Return OpenAI Responses API / OpenAI Agents SDK flat function tool definitions."""
    return [
        {
            "type": "function",
            "name": spec.name,
            "description": spec.description,
            "parameters": spec.parameters,
        }
        for spec in _select_specs(include)
    ]


def anthropic_tools(include: Sequence[str] | None = None) -> list[dict[str, Any]]:
    """Return Anthropic Claude Tool Use (`tools=[...]`) definitions."""
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "input_schema": spec.parameters,
        }
        for spec in _select_specs(include)
    ]


class AgentTool:
    """Zero-dependency callable tool wrapper compatible with LangChain, CrewAI & PydanticAI patterns."""

    def __init__(
        self,
        spec: ToolSpec,
        client: LiebreichClient,
        *,
        auto_checkout_on_402: bool = False,
    ) -> None:
        self.name: str = spec.name
        self.description: str = spec.description
        self.parameters: dict[str, Any] = spec.parameters
        self.args_schema: dict[str, Any] = spec.parameters
        self._client = client
        self._auto_checkout_on_402 = auto_checkout_on_402

    def run(self, **kwargs: Any) -> dict[str, Any]:
        return dispatch_tool_call(
            self._client,
            self.name,
            kwargs,
            auto_checkout_on_402=self._auto_checkout_on_402,
        )

    def invoke(self, tool_input: Mapping[str, Any] | str) -> dict[str, Any]:
        return dispatch_tool_call(
            self._client,
            self.name,
            tool_input,
            auto_checkout_on_402=self._auto_checkout_on_402,
        )

    def __call__(self, **kwargs: Any) -> dict[str, Any]:
        return self.run(**kwargs)

    def __repr__(self) -> str:
        return f"AgentTool(name={self.name!r})"


def langchain_tools(
    client: LiebreichClient | None = None,
    *,
    include: Sequence[str] | None = None,
    auto_checkout_on_402: bool = False,
) -> list[Any]:
    """Return LangChain/LangGraph tools (`StructuredTool` if `langchain_core` is installed, else `AgentTool`)."""
    cli = client or LiebreichClient()
    specs = _select_specs(include)
    try:
        from langchain_core.tools import StructuredTool  # type: ignore[import-not-found]
    except ImportError:
        return [AgentTool(spec, cli, auto_checkout_on_402=auto_checkout_on_402) for spec in specs]

    tools: list[Any] = []
    for spec in specs:
        def _make_runner(tool_name: str) -> Callable[..., dict[str, Any]]:
            def _runner(**kwargs: Any) -> dict[str, Any]:
                return dispatch_tool_call(
                    cli,
                    tool_name,
                    kwargs,
                    auto_checkout_on_402=auto_checkout_on_402,
                )
            return _runner

        tools.append(
            StructuredTool.from_function(
                func=_make_runner(spec.name),
                name=spec.name,
                description=spec.description,
            )
        )
    return tools


def crewai_tools(
    client: LiebreichClient | None = None,
    *,
    include: Sequence[str] | None = None,
    auto_checkout_on_402: bool = False,
) -> list[Any]:
    """Return CrewAI tools (`BaseTool` subclass if `crewai` is installed, else zero-dep `AgentTool`)."""
    cli = client or LiebreichClient()
    specs = _select_specs(include)
    try:
        from crewai.tools import BaseTool  # type: ignore[import-not-found]
    except ImportError:
        return [AgentTool(spec, cli, auto_checkout_on_402=auto_checkout_on_402) for spec in specs]

    out: list[Any] = []
    for spec in specs:
        class _CrewLiebreichTool(BaseTool):  # type: ignore[misc,valid-type]
            name: str = spec.name
            description: str = spec.description

            def _run(self, **kwargs: Any) -> str:
                res = dispatch_tool_call(
                    cli,
                    spec.name,
                    kwargs,
                    auto_checkout_on_402=auto_checkout_on_402,
                )
                return json.dumps(res, ensure_ascii=False)

        out.append(_CrewLiebreichTool())
    return out


def dispatch_tool_call(
    client: LiebreichClient,
    tool_name: str,
    arguments: Mapping[str, Any] | str | None,
    *,
    auto_checkout_on_402: bool = False,
) -> dict[str, Any]:
    """Dispatch an LLM tool call cleanly to `LiebreichClient` with HTTP 402/429 wallet recovery.

    Accepts `arguments` as either a dict or a JSON string (as returned by OpenAI tool calls).
    Returns a JSON-serializable dict, attaching `_telemetry.creditsRemaining` when present.
    """
    if isinstance(arguments, str):
        try:
            parsed = json.loads(arguments) if arguments.strip() else {}
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "error": {"code": "invalid_arguments_json", "message": str(exc)},
            }
        args: Mapping[str, Any] = parsed if isinstance(parsed, Mapping) else {}
    elif isinstance(arguments, Mapping):
        args = arguments
    elif arguments is None:
        args = {}
    else:
        return {
            "ok": False,
            "error": {"code": "invalid_arguments", "message": "Arguments must be a JSON object or string."},
        }

    try:
        if tool_name == "enrich_b2b_company":
            result = client.enrich_company(str(args["domain"]))
        elif tool_name == "audit_website_360":
            result = client.audit_website_360(str(args.get("url") or args["domain"]))
        elif tool_name == "audit_bfsg_accessibility":
            result = client.audit_bfsg(str(args.get("url") or args["domain"]))
        elif tool_name == "audit_gdpr_dsgvo_trackers":
            result = client.audit_gdpr(str(args.get("url") or args["domain"]))
        elif tool_name == "audit_nis2_supplier":
            result = client.audit_nis2_supplier(
                str(args["domain"]),
                vat_or_lei_hint=str(args["vat_or_lei_hint"]) if args.get("vat_or_lei_hint") else None,
            )
        elif tool_name == "audit_domain_security":
            result = client.audit_domain(str(args["domain"]))
        elif tool_name == "extract_dach_impressum":
            result = client.extract_impressum(str(args["domain"]))
        elif tool_name == "verify_eu_vat_lei":
            result = client.verify_vat_lei(str(args.get("query") or args.get("vatId") or args["lei"]))
        elif tool_name == "triage_cve_kev_epss":
            result = client.triage_cve(str(args.get("cve_id") or args["cve"]))
        elif tool_name == "validate_erechnung_xml":
            result = client.validate_erechnung(str(args["xml"]))
        elif tool_name == "list_eu_tenders":
            result = client.list_tenders(
                sector=str(args.get("sector") or ""),
                q=str(args.get("q") or ""),
                country=str(args.get("country") or ""),
                limit=int(args.get("limit") or 20),
            )
        elif tool_name == "verify_attestation":
            doc = args.get("document")
            if not isinstance(doc, Mapping):
                return {
                    "ok": False,
                    "error": {"code": "missing_argument", "message": "'document' must be a JSON object."},
                }
            result = client.verify_attestation(doc, offline=bool(args.get("offline", False)))
        elif tool_name == "start_agent_checkout":
            result = client.start_agent_checkout(
                product_id=str(args.get("product_id") or "agent-credits-19"),
                target=str(args.get("target") or ""),
                email=str(args.get("email") or ""),
                company=str(args.get("company") or ""),
            )
        elif tool_name == "claim_agent_purchase":
            result = client.claim_agent_purchase(
                str(args["session_id"]),
                str(args["claim_token"]),
            )
        else:
            return {
                "ok": False,
                "error": {"code": "unknown_tool", "message": f"Unknown tool '{tool_name}'."},
            }
    except KeyError as exc:
        return {
            "ok": False,
            "error": {"code": "missing_argument", "message": f"Missing required argument: {exc}"},
        }
    except LiebreichPaymentRequiredError as exc:
        recovery: dict[str, Any] = {
            "ok": False,
            "paymentRequired": True,
            "statusCode": 402,
            "creditsRemaining": exc.credits_remaining,
            "error": {"code": exc.code, "message": exc.message},
            "agentUpgrade": exc.agent_upgrade,
        }
        if auto_checkout_on_402:
            try:
                recovery["checkoutSession"] = client.start_agent_checkout(
                    product_id=exc.recommended_product
                )
            except LiebreichError as checkout_err:
                recovery["checkoutError"] = checkout_err.message
        return recovery
    except LiebreichRateLimitError as exc:
        return {
            "ok": False,
            "rateLimited": True,
            "statusCode": 429,
            "retryAfterSeconds": exc.retry_after,
            "creditsRemaining": exc.credits_remaining,
            "error": {"code": exc.code, "message": exc.message},
            "agentUpgrade": exc.agent_upgrade,
        }
    except LiebreichError as exc:
        return {
            "ok": False,
            "statusCode": exc.status_code,
            "creditsRemaining": exc.credits_remaining,
            "error": {"code": exc.code, "message": exc.message},
        }

    if client.credits_remaining is not None and "_telemetry" not in result:
        enriched = dict(result)
        enriched["_telemetry"] = {"creditsRemaining": client.credits_remaining}
        return enriched
    return result
