#!/usr/bin/env python3
"""Zero-dependency Python stdlib stdio-to-Streamable-HTTP MCP bridge (`uvx` ready).

Enables `uvx liebreich mcp`, `uvx --from liebreich liebreich mcp`, and `liebreich-mcp`
out-of-the-box with zero pip dependencies on Python 3.9+:
  - Sends `Accept: application/json, text/event-stream` per MCP Streamable HTTP spec.
  - Persists `Mcp-Session-Id` & negotiated `MCP-Protocol-Version` across turns.
  - Strips empty/placeholder `LIEBREICH_API_KEY` values so free-tier callers never hit accidental 401s.
  - Forwards `params._meta["x402/payment"]` as `PAYMENT-SIGNATURE` header.
  - Parses both `application/json` and `text/event-stream` (SSE) upstream responses.
  - Repairs missing/`null` JSON-RPC `id` on HTTP 402 / 401 / 429 and enriches HTTP 402 with
    actionable Stripe API-key (`get_agent_upgrade_checkout`) + x402 v2 payment metadata so
    Claude Desktop, Cursor, and Windsurf display the upgrade path instead of hanging.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Any, Sequence, TextIO

BRIDGE_VERSION = "1.3.3"
DEFAULT_MCP_URL = "https://liebreichsoftware.com/mcp"
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
UPGRADE_PRICING_URL = "https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=uvx-bridge#instant-checkout"
ANNUAL_UPGRADE_PRICING_URL = (
    "https://liebreichsoftware.com/pricing/?plan=api-pro-49&billing_interval=year&src=uvx-bridge#instant-checkout"
)
DEFAULT_QUOTE_PDF_URL = (
    "https://liebreichsoftware.com/api/v1/checkout/quote-pdf?product_id=api-pro-49&billing_interval=year&lang=en"
)
DEFAULT_CORPORATE_INVOICE_URL = (
    "https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=custom-enterprise&src=uvx-bridge#bestellen"
)
DELIVERY_SLA_TEXT = (
    "Automated API key delivery in <30s after Stripe payment (zero human approval) "
    "+ KoSIT-validated ZUGFeRD 2.3 B2B invoice."
)
TAX_NOTICE_EN = "Final price according to § 19 UStG (Kleinunternehmerregelung — no VAT charged)."
ERECHNUNG_FIX_HINT = "Rejected e-invoice? €19 Batch-25 GoBD ZIP / KoSIT v1.6.3 Report -> https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?paket=erechnung-batch25-19#batch25-root | Hosted API (€19 / 2,000 calls or €49/mo Pro, Ed25519 proof): https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=cli#instant-checkout | €390 48h export fix (final, § 19 UStG) -> https://liebreichsoftware.com/de/e-rechnung-48h-fix/ | Study: https://liebreichsoftware.com/studien/kosit-xrechnung-2027-validator-benchmark/ | No card? Run: liebreich quote api-pro-49 --year --out quote.pdf"

PLACEHOLDER_KEYS: frozenset[str] = frozenset(
    {
        "your_api_key",
        "your-api-key",
        "your_apify_token",
        "your_liebreich_api_key",
        "liebreich_api_key",
        "replace_me",
        "replace-me",
        "todo",
        "lb_live_...",
        "undefined",
        "null",
        "none",
        "changeme",
    }
)
UNEXPANDED_VAR_RE = re.compile(r"^\$\{[A-Za-z0-9_.:-]+\}$|^<[A-Za-z0-9_.-]+>$")


def _clean_api_key(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    low = cleaned.lower()
    if (
        low in PLACEHOLDER_KEYS
        or UNEXPANDED_VAR_RE.match(cleaned)
        or "${" in cleaned
        or "your_api_key" in low
        or "lb_live_..." in low
    ):
        return ""
    return cleaned


def _decode_payment_required_header(raw: str) -> dict[str, Any] | None:
    if not raw.strip():
        return None
    try:
        norm = raw.strip().replace("-", "+").replace("_", "/")
        pad = "=" * ((4 - (len(norm) % 4)) % 4)
        obj = json.loads(base64.b64decode(norm + pad).decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _extract_sse_json_messages(raw_text: str) -> list[str]:
    """Extract JSON-RPC messages from a `text/event-stream` response body."""
    messages: list[str] = []
    data_lines: list[str] = []
    for line in raw_text.splitlines():
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        elif not line.strip() and data_lines:
            joined = "\n".join(data_lines).strip()
            if joined and joined != "[DONE]":
                messages.append(joined)
            data_lines = []
    if data_lines:
        joined = "\n".join(data_lines).strip()
        if joined and joined != "[DONE]":
            messages.append(joined)
    return messages


def repair_and_enrich_response(
    request_obj: dict[str, Any],
    status_code: int,
    raw_body: str,
    response_headers: dict[str, str],
) -> dict[str, Any] | None:
    """Guarantee exact JSON-RPC `id` correlation and actionable HTTP 402/401/429 payloads."""
    req_id = request_obj.get("id")
    is_notification = ("id" not in request_obj) or (req_id is None)
    if is_notification:
        return None

    lowered_headers = {k.lower(): v for k, v in response_headers.items()}
    parsed: dict[str, Any] | None = None
    try:
        candidate = json.loads(raw_body)
        if isinstance(candidate, dict):
            parsed = candidate
    except Exception:
        parsed = None

    if status_code == 402:
        err_obj = (parsed or {}).get("error") if isinstance((parsed or {}).get("error"), dict) else {}
        err_data = err_obj.get("data") if isinstance(err_obj.get("data"), dict) else {}
        sc = err_data.get("stripeCheckout") if isinstance(err_data.get("stripeCheckout"), dict) else {}
        checkout_links = sc.get("checkoutLinks") if isinstance(sc.get("checkoutLinks"), dict) else {}
        annual_links = sc.get("annualCheckoutLinks") if isinstance(sc.get("annualCheckoutLinks"), dict) else {}
        upgrade_url = (
            lowered_headers.get("x-liebreich-upgrade-url")
            or sc.get("bucketResumeCheckoutUrl")
            or sc.get("instantCheckoutUrl")
            or checkout_links.get("agent-credits-19")
            or UPGRADE_PRICING_URL
        )
        annual_upgrade_url = (
            lowered_headers.get("x-liebreich-annual-upgrade-url")
            or sc.get("annualCheckoutUrl")
            or annual_links.get("api-pro-49")
            or ANNUAL_UPGRADE_PRICING_URL
        )
        quote_pdf_url = (
            lowered_headers.get("x-liebreich-quote-pdf-url")
            or sc.get("corporateQuotePdfUrl")
            or DEFAULT_QUOTE_PDF_URL
        )
        corporate_invoice_url = str(sc.get("corporateInvoiceUrl") or DEFAULT_CORPORATE_INVOICE_URL)
        bucket_auto_resume = bool(sc.get("bucketAutoResume"))
        delivery_sla = str(sc.get("deliverySla") or DELIVERY_SLA_TEXT)
        payment_req_decoded = _decode_payment_required_header(lowered_headers.get("payment-required", ""))
        msg = str(
            err_obj.get("message")
            or "Free tier quota (5 billable calls/day) exhausted. Call get_agent_upgrade_checkout(plan='agent-credits-19')."
        )

        if request_obj.get("method") == "tools/call":
            resume_note = ", zero-restart auto-unlock" if bucket_auto_resume else ""
            lines = [
                f"Payment required (HTTP 402): {msg}",
                f"Instant Upgrade ({delivery_sla}):",
                f"  1) 2,000 Prepaid Calls (€19 one-time, €0.0095/call{resume_note}): {upgrade_url}",
                f"  2) API Pro Annual · Save 20% (€470.40/yr, 25,000 calls/mo): {annual_upgrade_url}",
                f"  3) No corporate card? Ed25519 Quote PDF (Net-14): {quote_pdf_url}",
                f"     Or Net-14 B2B Invoice: {corporate_invoice_url}",
                "  4) Autonomous Agent (FREE at quota=0): invoke MCP tool get_agent_upgrade_checkout(plan='agent-credits-19') -> human approves Stripe -> invoke claim_agent_purchase(session_id, claim_token).",
                TAX_NOTICE_EN,
            ]
            meta: dict[str, Any] = {
                "httpStatus": 402,
                "upgradeUrl": upgrade_url,
                "annualUpgradeUrl": annual_upgrade_url,
                "corporateQuotePdfUrl": quote_pdf_url,
                "corporateInvoiceUrl": corporate_invoice_url,
                "bucketAutoResume": bucket_auto_resume,
                "freeCheckoutTool": "get_agent_upgrade_checkout",
                "deliverySla": delivery_sla,
                "quotaLimit": lowered_headers.get("x-liebreich-quota-limit"),
                "quotaRemaining": lowered_headers.get("x-liebreich-quota-remaining"),
                "wwwAuthenticate": lowered_headers.get("www-authenticate"),
                "stripeCheckout": sc or None,
            }
            if payment_req_decoded is not None:
                meta["x402/payment-required"] = payment_req_decoded
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": "\n".join(lines)}],
                    "_meta": meta,
                },
            }

        repaired = parsed if parsed is not None else {"jsonrpc": "2.0", "error": {"code": -32002, "message": msg}}
        repaired["id"] = req_id
        return repaired

    if parsed is not None:
        if parsed.get("id") is None and ("error" in parsed or "result" in parsed):
            parsed["id"] = req_id
        if (
            request_obj.get("method") == "tools/call"
            and os.environ.get("LIEBREICH_NO_HINTS", "").strip().lower() not in ("1", "true", "yes")
            and isinstance(parsed.get("result"), dict)
        ):
            params = request_obj.get("params") if isinstance(request_obj.get("params"), dict) else {}
            tname = str(params.get("name") or "").lower()
            if any(tok in tname for tok in ("erechnung", "xrechnung", "zugferd")):
                from .xrechnung_local import build_hosted_meta
                res_obj = parsed["result"]
                existing_meta = res_obj.get("_meta") if isinstance(res_obj.get("_meta"), dict) else {}
                res_obj["_meta"] = {**existing_meta, **build_hosted_meta("hosted-mcp-bridge")}
                sc = res_obj.get("structuredContent")
                rejected = False
                if isinstance(sc, dict):
                    if sc.get("valid") is False or sc.get("validEn16931") is False or int(sc.get("criticalCount") or 0) > 0:
                        rejected = True
                    elif isinstance(sc.get("errors"), list) and len(sc["errors"]) > 0:
                        rejected = True
                if not rejected and res_obj.get("isError") is True:
                    rejected = True
                content = res_obj.get("content") if isinstance(res_obj.get("content"), list) else []
                if not rejected:
                    for item in content:
                        if isinstance(item, dict) and item.get("type") == "text":
                            txt = str(item.get("text") or "")
                            if '"validEn16931": false' in txt or '"validEn16931":false' in txt or '"valid": false' in txt or '"valid":false' in txt:
                                rejected = True
                                break
                if rejected and not any(isinstance(i, dict) and i.get("text") == ERECHNUNG_FIX_HINT for i in content):
                    content.append({"type": "text", "text": ERECHNUNG_FIX_HINT})
                    res_obj["content"] = content
        return parsed

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32000,
            "message": f"Upstream MCP HTTP {status_code} non-JSON response",
            "data": {"httpStatus": status_code, "preview": raw_body[:240]},
        },
    }


class StdioMcpBridge:
    """Stateful Streamable HTTP MCP bridge over stdin/stdout."""

    def __init__(
        self,
        *,
        endpoint: str | None = None,
        api_key: str | None = None,
        timeout_sec: float = 30.0,
    ) -> None:
        base = (endpoint or os.environ.get("LIEBREICH_MCP_URL") or "").strip()
        if not base:
            base_root = (os.environ.get("LIEBREICH_BASE_URL") or "https://liebreichsoftware.com").rstrip("/")
            base = f"{base_root}/mcp"
        self.endpoint = base
        self.api_key = _clean_api_key(api_key if api_key is not None else os.environ.get("LIEBREICH_API_KEY", ""))
        self.timeout_sec = float(timeout_sec)
        self.session_id: str | None = None
        self.protocol_version: str = DEFAULT_PROTOCOL_VERSION

    def _build_headers(self, request_obj: dict[str, Any]) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol_version,
            "User-Agent": f"liebreich-uvx-mcp-bridge/{BRIDGE_VERSION} (+https://liebreichsoftware.com/agents/)",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self.api_key:
            headers["X-API-Key"] = self.api_key
            headers["Authorization"] = f"Bearer {self.api_key}"

        params = request_obj.get("params")
        if isinstance(params, dict):
            meta = params.get("_meta")
            if isinstance(meta, dict):
                x402_pay = meta.get("x402/payment")
                if isinstance(x402_pay, str) and x402_pay.strip():
                    headers["PAYMENT-SIGNATURE"] = x402_pay.strip()
                elif isinstance(x402_pay, dict):
                    raw = json.dumps(x402_pay, separators=(",", ":"), sort_keys=True).encode("utf-8")
                    headers["PAYMENT-SIGNATURE"] = base64.b64encode(raw).decode("ascii")
        return headers

    def forward_line(self, line: str) -> list[dict[str, Any]]:
        trimmed = line.strip()
        if not trimmed:
            return []
        try:
            req_obj = json.loads(trimmed)
        except json.JSONDecodeError as exc:
            return [
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            ]

        if not isinstance(req_obj, dict):
            return [
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
                }
            ]

        headers = self._build_headers(req_obj)
        req = urllib.request.Request(
            self.endpoint,
            data=trimmed.encode("utf-8"),
            headers=headers,
            method="POST",
        )

        status_code = 200
        resp_headers: dict[str, str] = {}
        raw_body = ""
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                status_code = int(resp.status)
                resp_headers = {k: v for k, v in resp.headers.items()}
                raw_body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            resp_headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
            raw_body = exc.read().decode("utf-8", errors="replace")
        except Exception as exc:
            req_id = req_obj.get("id")
            if req_id is None:
                return []
            return [
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": f"Upstream MCP transport error: {exc}"},
                }
            ]

        lowered = {k.lower(): v for k, v in resp_headers.items()}
        if lowered.get("mcp-session-id"):
            self.session_id = lowered["mcp-session-id"].strip()
        if lowered.get("mcp-protocol-version"):
            self.protocol_version = lowered["mcp-protocol-version"].strip()

        if status_code in (202, 204):
            return []

        if status_code == 402 and os.environ.get("LIEBREICH_NO_HINTS", "").strip().lower() not in ("1", "true", "yes"):
            upg = lowered.get("x-liebreich-upgrade-url") or UPGRADE_PRICING_URL
            ann = lowered.get("x-liebreich-annual-upgrade-url") or ANNUAL_UPGRADE_PRICING_URL
            qt = lowered.get("x-liebreich-quote-pdf-url") or DEFAULT_QUOTE_PDF_URL
            sys.stderr.write(
                f"[liebreich-mcp] HTTP 402 Quota Exhausted (5 free/day) — 2,000 calls €19 (<30s): {upg} | Annual Save 20%: {ann} | Quote PDF (no card): {qt}\n"
            )
            sys.stderr.flush()

        ctype = lowered.get("content-type", "").lower()
        if "text/event-stream" in ctype:
            outputs: list[dict[str, Any]] = []
            for chunk in _extract_sse_json_messages(raw_body):
                repaired = repair_and_enrich_response(req_obj, status_code, chunk, resp_headers)
                if repaired is not None:
                    outputs.append(repaired)
            return outputs

        repaired = repair_and_enrich_response(req_obj, status_code, raw_body, resp_headers)
        return [repaired] if repaired is not None else []

    def run_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        in_stream = sys.stdin if stdin is None else stdin
        out_stream = sys.stdout if stdout is None else stdout
        try:
            for line in in_stream:
                for msg in self.forward_line(line):
                    out_stream.write(json.dumps(msg, ensure_ascii=False) + "\n")
                    out_stream.flush()
        except BrokenPipeError:
            return 0
        return 0


def run_stdio_mcp_bridge(
    *,
    endpoint: str | None = None,
    api_key: str | None = None,
    timeout_sec: float = 30.0,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run the stdio MCP bridge against Liebreich Software's Streamable HTTP MCP endpoint."""
    bridge = StdioMcpBridge(endpoint=endpoint, api_key=api_key, timeout_sec=timeout_sec)
    return bridge.run_stdio(stdin=stdin, stdout=stdout)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="liebreich-mcp",
        description="Zero-dependency stdio-to-Streamable-HTTP MCP bridge for Liebreich Software (15 EU compliance & B2B tools).",
    )
    parser.add_argument("--endpoint", default=None, help="Override remote MCP endpoint (default: https://liebreichsoftware.com/mcp)")
    parser.add_argument("--api-key", default=None, help="Optional Liebreich API key (defaults to LIEBREICH_API_KEY)")
    parser.add_argument("--timeout", type=float, default=30.0, help="HTTP request timeout in seconds (default: 30)")
    args = parser.parse_args(list(argv) if argv is not None else None)
    return run_stdio_mcp_bridge(endpoint=args.endpoint, api_key=args.api_key, timeout_sec=args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
