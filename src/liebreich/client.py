"""Zero-dependency HTTP client for Liebreich Software's B2B Enrichment & EU Compliance APIs."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .attestation import verify_attestation_offline
from .exceptions import (
    LiebreichAuthError,
    LiebreichError,
    LiebreichPaymentRequiredError,
    LiebreichRateLimitError,
    LiebreichValidationError,
    WalletTelemetry,
)
from .mcp_bridge import _clean_api_key

DEFAULT_BASE_URL = "https://liebreichsoftware.com"
SDK_VERSION = "1.3.2"
MAX_CRA_REQUEST_BYTES = 32 * 1024  # Strictly < 32 KiB (32,768 bytes)
MAX_CRA_CVES = 250
_CRA_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_CRA_REPO_HASH_RE = re.compile(r"^[0-9a-fA-F]{8,64}$")

# Custom transport signature for testing or custom HTTP backends:
# (method, url, headers, body_bytes, timeout) -> (status_code, response_headers_dict, body_bytes)
TransportFn = Callable[
    [str, str, dict[str, str], bytes | None, float],
    tuple[int, dict[str, str], bytes],
]


def _default_urllib_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, resp.read()
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        raw = exc.read()
        return int(exc.code), resp_headers, raw
    except urllib.error.URLError as exc:
        raise LiebreichError(
            f"Network transport error calling {url}: {exc.reason}",
            code="transport_error",
        ) from exc
    except TimeoutError as exc:
        raise LiebreichError(
            f"Request timed out after {timeout}s calling {url}",
            code="timeout",
        ) from exc


class LiebreichClient:
    """Typed, zero-bloat Python client wrapping all Liebreich Software REST & Attestation APIs.

    Features:
    - Zero mandatory third-party dependencies (stdlib `urllib.request`).
    - Automatic `X-Liebreich-Credits-Remaining` prepaid wallet telemetry tracking.
    - Structured `LiebreichPaymentRequiredError` (HTTP 402) with `agentUpgrade` metadata.
    - Automatic in-memory API key activation on `claim_agent_purchase(..., auto_set_api_key=True)`.
    - Online (`POST /api/v1/verify-attestation`) AND offline (`/.well-known/jwks.json`)
      Ed25519 proof verification.
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float = 30.0,
        user_agent: str | None = None,
        on_telemetry: Callable[[WalletTelemetry], None] | None = None,
        transport: TransportFn | None = None,
    ) -> None:
        self.api_key: str = _clean_api_key(
            api_key
            if api_key is not None
            else (os.environ.get("LIEBREICH_API_KEY") or "")
        )
        resolved_base = base_url or os.environ.get("LIEBREICH_BASE_URL") or DEFAULT_BASE_URL
        self.base_url: str = resolved_base.rstrip("/")
        self.timeout: float = float(timeout)
        self.user_agent: str = (
            user_agent
            or f"liebreich-python/{SDK_VERSION} (+https://github.com/Liebreich-Software/liebreich-python)"
        )
        self.on_telemetry = on_telemetry
        self._transport: TransportFn = transport or _default_urllib_transport

        self.credits_remaining: int | None = None
        self.last_telemetry: WalletTelemetry | None = None
        self._jwks_cache: dict[str, Any] | None = None

    def _headers(
        self,
        content_type: str | None = "application/json",
        *,
        include_auth: bool = True,
    ) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": self.user_agent,
        }
        if content_type:
            headers["Content-Type"] = content_type
        if include_auth and self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
            headers["X-API-Key"] = self.api_key
        return headers

    def _parse_int_header(self, headers: Mapping[str, str], name: str) -> int | None:
        raw = headers.get(name.lower())
        if raw is None:
            return None
        try:
            return int(str(raw).strip())
        except ValueError:
            return None

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: Mapping[str, Any] | None = None,
        raw_body: bytes | None = None,
        content_type: str | None = "application/json",
        query: Mapping[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
        include_auth: bool = True,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if query:
            clean_q = {k: str(v) for k, v in query.items() if v is not None and str(v) != ""}
            if clean_q:
                url = f"{url}?{urllib.parse.urlencode(clean_q)}"

        body_bytes: bytes | None = raw_body
        if json_body is not None:
            body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            content_type = content_type or "application/json"
        elif method == "GET":
            content_type = None

        headers = self._headers(content_type=content_type, include_auth=include_auth)
        if extra_headers:
            headers.update(extra_headers)
        status, resp_headers, resp_bytes = self._transport(
            method, url, headers, body_bytes, self.timeout
        )
        headers_lc = {k.lower(): v for k, v in resp_headers.items()}

        credits_rem = self._parse_int_header(headers_lc, "x-liebreich-credits-remaining")
        retry_after = self._parse_int_header(headers_lc, "retry-after")
        if credits_rem is not None:
            self.credits_remaining = credits_rem

        telemetry = WalletTelemetry(
            credits_remaining=credits_rem,
            status_code=status,
            endpoint=path,
            retry_after=retry_after,
        )
        self.last_telemetry = telemetry
        if self.on_telemetry is not None:
            self.on_telemetry(telemetry)

        text = resp_bytes.decode("utf-8", errors="replace")
        try:
            parsed: Any = json.loads(text) if text.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": text}

        data: dict[str, Any] = parsed if isinstance(parsed, dict) else {"data": parsed}

        if 200 <= status < 300:
            return data

        err_obj = data.get("error") if isinstance(data.get("error"), dict) else {}
        err_code = str(err_obj.get("code") or f"http_{status}")
        err_msg = str(err_obj.get("message") or f"HTTP {status} error calling {path}")
        if retry_after is None and isinstance(err_obj.get("retryAfterSeconds"), int):
            retry_after = int(err_obj["retryAfterSeconds"])

        if status == 402:
            self.credits_remaining = 0
            raise LiebreichPaymentRequiredError(
                err_msg,
                code=err_code,
                payload=data,
                credits_remaining=credits_rem if credits_rem is not None else 0,
                upgrade_url=headers_lc.get("x-liebreich-upgrade-url"),
                annual_upgrade_url=headers_lc.get("x-liebreich-annual-upgrade-url"),
                quote_pdf_url=headers_lc.get("x-liebreich-quote-pdf-url"),
            )
        if status == 429:
            raise LiebreichRateLimitError(
                err_msg,
                code=err_code,
                retry_after=retry_after,
                payload=data,
                credits_remaining=credits_rem,
            )
        if status in (401, 403):
            raise LiebreichAuthError(
                err_msg,
                status_code=status,
                code=err_code,
                payload=data,
                credits_remaining=credits_rem,
            )
        if status == 400:
            raise LiebreichValidationError(
                err_msg,
                status_code=400,
                code=err_code,
                payload=data,
                credits_remaining=credits_rem,
            )
        raise LiebreichError(
            err_msg,
            status_code=status,
            code=err_code,
            payload=data,
            credits_remaining=credits_rem,
        )

    # ------------------------------------------------------------------
    # 1. Core B2B Enrichment & EU Compliance Endpoints
    # ------------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        """Return live API service health and registered engine list."""
        return self._request_json("GET", "/api/v1/health", include_auth=False)

    def enrich_company(self, domain: str) -> dict[str, Any]:
        """4-in-1 global B2B enrichment: tech stack (89 web/DNS rules), GLEIF LEI/VAT, contacts & ATS hiring velocity."""
        return self._request_json("POST", "/api/v1/company-enrich", json_body={"domain": domain})

    def audit_website_360(self, url: str) -> dict[str, Any]:
        """4-pillar 360° EU website legal & security audit (GDPR + WCAG/BFSG + Imprint + Cyber)."""
        return self._request_json("POST", "/api/v1/website-360-check", json_body={"domain": url})

    def audit_bfsg(self, url: str) -> dict[str, Any]:
        """26-rule WCAG 2.2 AA, EN 301 549 & German § 14 BFSG accessibility audit with HTML fixes."""
        return self._request_json("POST", "/api/v1/bfsg-check", json_body={"domain": url})

    def audit_gdpr(self, url: str) -> dict[str, Any]:
        """EU GDPR / German DSGVO & § 25 TDDDG pre-consent cookies, remote Google Fonts & tracker audit."""
        return self._request_json("POST", "/api/v1/dsgvo-check", json_body={"domain": url})

    def audit_nis2_supplier(
        self,
        domain: str,
        *,
        vat_or_lei_hint: str | None = None,
    ) -> dict[str, Any]:
        """4-layer NIS2 (§ 30 BSIG) & EU DORA supplier KYB + cyber hygiene risk dossier."""
        target = domain.strip()
        if vat_or_lei_hint:
            hint = vat_or_lei_hint.strip().upper()
            if len(hint) == 20 and hint.isalnum():
                target = f"{target}|LEI:{hint}"
            else:
                target = f"{target}|VAT:{hint}"
        return self._request_json("POST", "/api/v1/nis2-supplier-check", json_body={"domain": target})

    def audit_domain(self, domain: str) -> dict[str, Any]:
        """Non-intrusive domain cyber audit (RDAP, SPF/DMARC/CAA, TLS, headers, trust center & tech stack)."""
        return self._request_json("POST", "/api/v1/domain-audit", json_body={"domain": domain})

    def extract_impressum(self, domain: str) -> dict[str, Any]:
        """DACH Impressum (§ 5 DDG / ECG) extractor for legal name, CEO, VAT ID & Handelsregister."""
        return self._request_json("POST", "/api/v1/impressum-check", json_body={"domain": domain})

    def verify_vat_lei(self, query: str) -> dict[str, Any]:
        """Official EU Commission VIES VAT (§ 6a UStG) & GLEIF v1 ISO-17442 LEI verification."""
        return self._request_json("POST", "/api/v1/vat-lei-check", json_body={"domain": query})

    def triage_cve(self, cve_id: str) -> dict[str, Any]:
        """CISA KEV + FIRST EPSS + NIST NVD deterministic SLA patch triage."""
        return self._request_json("POST", "/api/v1/cve-triage", json_body={"domain": cve_id})

    def cra_enisa_check(
        self,
        matched_cves: Sequence[str] | None = None,
        *,
        product_name: str = "",
        component_count: int = 0,
        redacted_private_count: int = 0,
        has_formal_sbom: bool = False,
        has_pinned_lockfile: bool = False,
        has_cvd_policy: bool = False,
        has_support_period_declared: bool = False,
        has_update_signing: bool = False,
        critical_unpatched_count: int = 0,
        generate_srp_draft: bool = False,
        repo_hash: str | None = None,
    ) -> dict[str, Any]:
        """EU CRA Art. 14 check against ENISA EUVD, CISA KEV & FIRST EPSS (Ed25519-signed).

        Zero-egress contract: accepts public CVE IDs and hygiene booleans only (no source code,
        lockfiles, raw SBOMs, or private package names). Enforces the strict `< 32 KiB` body limit
        and `X-Liebreich-Repo-Hash` hex format client-side before sending any network request.
        """
        if matched_cves is None:
            clean_cves: list[str] = []
        elif isinstance(matched_cves, (str, bytes)):
            raise LiebreichValidationError(
                "'matched_cves' must be a sequence of CVE ID strings, not a single string.",
                status_code=400,
                code="invalid_request",
            )
        else:
            seen: set[str] = set()
            clean_cves = []
            for item in matched_cves:
                if not isinstance(item, str):
                    raise LiebreichValidationError(
                        "Each entry in 'matched_cves' must be a CVE ID string.",
                        status_code=400,
                        code="invalid_request",
                    )
                cand = item.strip().upper()
                if not _CRA_CVE_RE.match(cand):
                    raise LiebreichValidationError(
                        f"Invalid CVE ID rejected: {item[:40]!r}",
                        status_code=400,
                        code="invalid_request",
                    )
                if cand not in seen:
                    seen.add(cand)
                    clean_cves.append(cand)
            clean_cves.sort()

        if len(clean_cves) > MAX_CRA_CVES:
            raise LiebreichValidationError(
                f"Too many CVEs ({len(clean_cves)} > {MAX_CRA_CVES}).",
                status_code=400,
                code="invalid_request",
            )

        extra_headers: dict[str, str] | None = None
        if repo_hash is not None and repo_hash.strip():
            rh = repo_hash.strip()
            if not _CRA_REPO_HASH_RE.match(rh):
                raise LiebreichValidationError(
                    "repo_hash must be an anonymized 8-64 character hex digest.",
                    status_code=400,
                    code="invalid_repo_hash",
                )
            extra_headers = {"X-Liebreich-Repo-Hash": rh}

        body: dict[str, Any] = {
            "schema": "liebreich-cra-enisa-request/v2",
            "matchedCves": clean_cves,
            "componentCount": max(0, int(component_count)),
            "redactedPrivateCount": max(0, int(redacted_private_count)),
            "hasFormalSbom": bool(has_formal_sbom),
            "hasPinnedLockfile": bool(has_pinned_lockfile),
            "hasCvdPolicy": bool(has_cvd_policy),
            "hasSupportPeriodDeclared": bool(has_support_period_declared),
            "hasUpdateSigning": bool(has_update_signing),
            "criticalUnpatchedCount": max(0, int(critical_unpatched_count)),
            "productName": str(product_name),
        }
        if generate_srp_draft:
            body["generateSrpDraft"] = True

        raw_body = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(raw_body) >= MAX_CRA_REQUEST_BYTES:
            raise LiebreichValidationError(
                f"Request payload ({len(raw_body)} bytes) exceeds strict < {MAX_CRA_REQUEST_BYTES} byte (32 KiB) limit.",
                status_code=413,
                code="payload_too_large",
            )

        return self._request_json(
            "POST",
            "/api/v1/cra-enisa-check",
            raw_body=raw_body,
            content_type="application/json",
            extra_headers=extra_headers,
        )

    def validate_erechnung(self, payload: str | bytes | Path) -> dict[str, Any]:
        """Validate XRechnung 3.0 (UBL/CII) XML or ZUGFeRD/Factur-X PDF strictly in RAM.

        Accepts:
        - A raw XML string (`"<Invoice ...>"`)
        - Raw XML or PDF bytes (`b"%PDF-..."` or `b"<?xml ..."`)
        - A local `pathlib.Path` to an `.xml` or `.pdf` invoice file
        """
        if isinstance(payload, Path):
            raw = payload.read_bytes()
            is_pdf = payload.suffix.lower() == ".pdf" or raw.lstrip().startswith(b"%PDF")
            ctype = "application/pdf" if is_pdf else "application/xml"
            return self._request_json(
                "POST",
                "/api/v1/erechnung-check",
                raw_body=raw,
                content_type=ctype,
            )
        if isinstance(payload, bytes):
            is_pdf = payload.lstrip().startswith(b"%PDF")
            ctype = "application/pdf" if is_pdf else "application/xml"
            return self._request_json(
                "POST",
                "/api/v1/erechnung-check",
                raw_body=payload,
                content_type=ctype,
            )
        if isinstance(payload, str):
            return self._request_json(
                "POST",
                "/api/v1/erechnung-check",
                json_body={"xml": payload},
            )
        raise LiebreichValidationError(
            f"Unsupported e-invoice payload type: {type(payload).__name__}",
            status_code=400,
            code="invalid_payload",
        )

    def list_tenders(
        self,
        *,
        sector: str = "",
        q: str = "",
        country: str = "",
        limit: int = 50,
    ) -> dict[str, Any]:
        """Query the filterable pan-EU TED v3 & German DÖE public procurement feed."""
        return self._request_json(
            "GET",
            "/api/v1/tenders",
            query={"sector": sector, "q": q, "country": country, "limit": limit},
        )

    # ------------------------------------------------------------------
    # 2. Headless AI Agent Commerce (€19 Prepaid Wallet / Audits)
    # ------------------------------------------------------------------

    def checkout_status(self) -> dict[str, Any]:
        """Return Stripe checkout status and full self-serve product catalog."""
        return self._request_json("GET", "/api/v1/checkout/status", include_auth=False)

    def download_quote_pdf(
        self,
        product_id: str = "api-pro-49",
        *,
        billing_interval: str = "month",
        lang: str = "en",
        quantity: int = 1,
    ) -> dict[str, Any]:
        """Download an Ed25519-signed Corporate Net-14 Quote PDF (no card required, § 19 UStG)."""
        import re as _re
        clean_sku = str(product_id or "api-pro-49").strip()
        if not _re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{1,63}", clean_sku):
            raise LiebreichValidationError(f"Invalid product_id: {clean_sku}", status_code=400, code="invalid_sku")
        clean_lang = "de" if str(lang or "en").strip().lower() == "de" else "en"
        clean_interval = "year" if str(billing_interval or "month").strip().lower() == "year" else "month"
        query = urllib.parse.urlencode(
            {
                "product_id": clean_sku,
                "billing_interval": clean_interval,
                "lang": clean_lang,
                "quantity": max(1, int(quantity)),
            }
        )
        url = f"{self.base_url}/api/v1/checkout/quote-pdf?{query}"
        headers = self._headers(content_type=None, include_auth=False)
        headers["Accept"] = "application/pdf"
        status, resp_headers, resp_bytes = self._transport("GET", url, headers, None, self.timeout)
        headers_lc = {k.lower(): v for k, v in resp_headers.items()}
        if status != 200 or not resp_bytes.startswith(b"%PDF-"):
            raise LiebreichError(
                f"Quote PDF request failed (HTTP {status})",
                status_code=status,
                code="quote_pdf_failed",
            )
        return {
            "bytes": resp_bytes,
            "quoteUrl": url,
            "quoteRef": headers_lc.get("x-liebreich-quote-ref"),
            "ed25519Kid": headers_lc.get("x-liebreich-ed25519-kid"),
            "sha256": headers_lc.get("x-content-sha256"),
        }

    def start_agent_checkout(
        self,
        *,
        product_id: str = "agent-credits-19",
        target: str = "",
        email: str = "",
        company: str = "",
    ) -> dict[str, Any]:
        """Agent Commerce Step 1/2: create a 1-tap Stripe approval link + cryptographic claim token."""
        body: dict[str, Any] = {"product_id": product_id}
        if target:
            body["target"] = target
        if email:
            body["email"] = email
        if company:
            body["company"] = company
        return self._request_json("POST", "/api/v1/agent/checkout", json_body=body)

    def claim_agent_purchase(
        self,
        session_id: str,
        claim_token: str,
        *,
        auto_set_api_key: bool = True,
    ) -> dict[str, Any]:
        """Agent Commerce Step 2/2: exchange paid session_id + claim_token for live `lb_live_...` key.

        When `auto_set_api_key=True` (default) and the response contains `apiKey`, the client
        immediately activates the new key in memory for subsequent requests.
        """
        result = self._request_json(
            "POST",
            "/api/v1/agent/claim",
            json_body={"session_id": session_id, "claim_token": claim_token},
        )
        status = str(result.get("status") or "").strip().lower()
        new_key = result.get("apiKey")
        if (
            auto_set_api_key
            and status != "awaiting_payment"
            and isinstance(new_key, str)
            and new_key.strip()
        ):
            self.api_key = new_key.strip()
        return result

    # ------------------------------------------------------------------
    # 3. Ed25519 Proof-Carrying Attestation Verification
    # ------------------------------------------------------------------

    def get_jwks(self, *, refresh: bool = False) -> dict[str, Any]:
        """Fetch and cache Liebreich Software's public Ed25519 JWKS (`/.well-known/jwks.json`)."""
        if self._jwks_cache is not None and not refresh:
            return self._jwks_cache
        doc = self._request_json("GET", "/.well-known/jwks.json", include_auth=False)
        self._jwks_cache = doc
        return doc

    def verify_attestation(
        self,
        document: Mapping[str, Any],
        *,
        detached_proof: Mapping[str, Any] | None = None,
        offline: bool = False,
        jwks: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Verify an Ed25519 proof-carrying Liebreich compliance/enrichment payload.

        - `offline=False` (default): calls `POST /api/v1/verify-attestation`.
        - `offline=True`: verifies locally against `jwks` (or cached `/.well-known/jwks.json`)
          using `cryptography` Ed25519 — zero data leaves the client machine.
        """
        if offline:
            resolved_jwks = jwks if jwks is not None else self.get_jwks()
            return verify_attestation_offline(
                document,
                resolved_jwks,
                detached_proof=detached_proof,
            ).to_dict()

        if detached_proof is not None:
            body: dict[str, Any] = {"payload": dict(document), "proof": dict(detached_proof)}
        else:
            body = dict(document)
        return self._request_json(
            "POST",
            "/api/v1/verify-attestation",
            json_body=body,
            include_auth=False,
        )
