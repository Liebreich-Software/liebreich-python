# `liebreich` — Official Python SDK, Offline 2027 E-Rechnung & ZeroCI CLIs & `uvx` MCP Bridge (`v1.3.3`)

[![WCAG 2.2 AA · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?domain=liebreichsoftware.com&kind=bfsg)](https://liebreichsoftware.com/verify/?domain=liebreichsoftware.com)
[![Cyber Hygiene · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?domain=liebreichsoftware.com&kind=cyber)](https://liebreichsoftware.com/verify/?domain=liebreichsoftware.com)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://github.com/Liebreich-Software/liebreich-python)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero_stdlib_only-16a34a?style=flat-square)](pyproject.toml)

**Zero-bloat, fully typed Python SDK, CLI, and AI Agent Tool Adapters** for **[Liebreich Software](https://liebreichsoftware.com)**'s deterministic B2B enrichment, EU compliance, and **Ed25519 Proof-Carrying Attestation** engines.

Replace brittle headless scrapers and manual multi-vendor compliance spreadsheets with **zero mandatory dependencies** (pure Python stdlib `urllib`), built-in **OpenAI / Anthropic / LangChain / CrewAI** tool adapters, automatic **`HTTP 402` & `X-Liebreich-Credits-Remaining`** prepaid wallet telemetry, and **offline cryptographic Ed25519 verification**.

---

## Zero-Egress Offline XRechnung 3.0.2 / ZUGFeRD 2.3 Validator (`01.01.2027` Mandate)

Validate German B2B & B2G e-invoices **100% locally offline** — single files OR full invoice directories, with JSON and SARIF 2.1.0 CI reports (zero network egress, GDPR/GoBD-safe / **100 % lokale EN-16931-Vorprüfung ohne Upload für die E-Rechnungspflicht 2027**):

![XRechnung & ZUGFeRD 15s Live KoSIT Validator Walkthrough](https://liebreichsoftware.com/assets/demos/demo_01_xrechnung_kosit_pdf.webp)

> **Enterprise Procurement & Security Review:** [1-Page Zero-Egress Security & GDPR AVV (PDF, 97 KB)](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf) · [2-Page CAIQ-Lite v4.0.3 (PDF, 125 KB)](https://liebreichsoftware.com/assets/docs/liebreich-enterprise-caiq-lite-2027.pdf) · [CycloneDX 1.5 SBOM Index (JSON)](https://liebreichsoftware.com/assets/docs/liebreich-sbom-index-2027.json) · [15s XRechnung Demo MP4 (234 KB)](https://liebreichsoftware.com/assets/demos/demo_01_xrechnung_kosit_pdf.mp4) · [15s ZeroCI Demo MP4 (174 KB)](https://liebreichsoftware.com/assets/demos/demo_02_zeroci_offline_scanner.mp4) · [SECURITY.md](SECURITY.md).

```bash
pip install liebreich
liebreich-xrechnung ./invoice.xml
liebreich-xrechnung ./invoices-dir/ --format sarif --out xrechnung.sarif.json
liebreich --json xrechnung-local ./zugferd-invoice.pdf
```

```python
from pathlib import Path
from liebreich import validate_erechnung_local, validate_erechnung_directory_local

result = validate_erechnung_local(Path("invoice.xml"), profile="auto")
batch = validate_erechnung_directory_local(Path("./invoices"), profile="xrechnung-3.0")
print(result["valid"], result["errorCount"], batch["filesChecked"])
```

- **1-command control test (red → green first, then own export — local, 0 upload):** Run `cases/06_br_co_10/invalid.xml` (must fail) and `valid.xml` (must pass) from [`xrechnung-3-0-2-erp-acceptance-tests`](https://github.com/Liebreich-Software/xrechnung-3-0-2-erp-acceptance-tests) (`./run-tests.sh --engine preflight` or `liebreich-xrechnung`), then test your own anonymized export locally. Still failing? [ERP-E-Rechnungs-Regressionstest (`390 €` Endpreis § 19 UStG)](https://liebreichsoftware.com/de/erp-erechnung-regressionstest/?src=erp-test).
- **Kostenloser Zero-Storage KoSIT v1.6.3 Browser-Validator & Auto-Fix (DE Server-RAM · bis 6 MB ZUGFeRD PDF / 2 MB XML · `0` Speicherung · `26` Auto-Fix-Regeln) + KoSIT-Prüfbericht (`19 €` Endpreis § 19 UStG):** [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)
- **`19 €` Einzelfehler-Diagnose ohne Rechnungs-Upload** *(Endpreis gemäß § 19 UStG, keine USt.-Ausweisung — `0` invoice upload)*: [liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung)
- **Empirical KoSIT v1.6.3 Benchmark Study ([DE](https://liebreichsoftware.com/studien/kosit-xrechnung-2027-validator-benchmark/) · [EN](https://liebreichsoftware.com/studien/kosit-xrechnung-2027-validator-benchmark/?lang=en)):** **7/7** `XPTY0004` vectors break Saxon with HTTP 422 while marking the crashed Schematron step `valid="true"`, plus **6** practical blindspots returning HTTP 200 `<rep:accept/>` (KoSIT v1.6.3 / XRechnung Schematron 2.6.0, `validator#214` & `#148`).
- **Hosted KoSIT v1.6.3 + Ed25519 Signed GoBD Audit Proof (`RAM-only`, `0` disk storage):** €19 one-time (`2,000` Pro calls, `€0.0095/call`, `agent-credits-19`) · €49/mo API Pro (`25,000` calls/mo, `api-pro-49`) · €470.40/yr Annual Save 20% ([1-Click Checkout](https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=pypi#instant-checkout) · Net-14 Quote PDF: `liebreich quote api-pro-49 --year --out quote.pdf` · final prices, § 19 UStG).
- **`390 €` 48h-Fixpaket** *(bis zu 5 anonymisierte Musterdateien, CI-Check, 30 Tage Regression-Check, Stripe oder B2B-Rechnung · Endpreis gemäß § 19 UStG)*: [DE 48h-Fixpaket](https://liebreichsoftware.com/de/e-rechnung-48h-fix/) · [EN Overview](https://liebreichsoftware.com/en/germany-einvoicing-2027-xrechnung-fix/) · [30+ German Error & ERP Rescue Guides](https://liebreichsoftware.com/tools/de/xrechnung-fehler/) · [GitHub Action](https://github.com/Liebreich-Software/xrechnung-en16931-action)

---

## Zero-Egress Offline ZeroCI Pre-Flight Auditor (`liebreich-zeroci`)

Audit `.github/workflows/*.yml`, `action.yml`, `Dockerfile*`, and `docker-compose*.yml` **100% locally offline** with ZeroCI-compatible deterministic rule IDs (`ZC-GHA-*`, `ZC-DKR-*`, `ZC-CMP-*`), symlink-escape jailing, `[REDACTED len=N]` secret masking, and SARIF 2.1.0 export (`0` external binaries, `0` telemetry):

```bash
liebreich-zeroci --repo . --format sarif --out zeroci.sarif.json --fail-on error
liebreich zeroci --repo . --format json
```

```python
from liebreich import audit_ci_workspace_local, build_zeroci_sarif

report = audit_ci_workspace_local(".")
print(report["summary"]["score"], report["summary"]["errors"])
sarif = build_zeroci_sarif(report)
```

- **ZeroCI IDE Studio (VS Code, Cursor, Windsurf, VSCodium — Interactive DAG & 1-Click Quick-Fixes):** [liebreichsoftware.com/apps/zeroci/](https://liebreichsoftware.com/apps/zeroci/)
- **ZeroCI GitHub Action (`@v1`) & Homebrew CLI (`brew install liebreich-software/tap/zeroci`):** [Liebreich-Software/zeroci](https://github.com/Liebreich-Software/zeroci)

---

## Native `uvx` Stdio MCP Bridge (`uvx liebreich mcp`)

Connect **Claude Desktop, Cursor, Windsurf, or any MCP client** directly to Liebreich Software's 15 deterministic EU compliance & B2B tools with zero npm/Node installation:

```bash
uvx liebreich mcp
# or after `pip install liebreich`:
liebreich-mcp
```

- Persists `Mcp-Session-Id` & `MCP-Protocol-Version`, parses both JSON and SSE (`text/event-stream`), strips unexpanded placeholder keys, forwards `params._meta["x402/payment"]`, and preserves JSON-RPC `id` on HTTP 402 quota messages.


## Install (Zero Mandatory Dependencies)

```bash
pip install liebreich
```

Optional: enable **offline local Ed25519 signature verification** against `/.well-known/jwks.json` (zero data leaves your machine):

```bash
pip install "liebreich[crypto]"
```

---

## 1. Quick Start (`LiebreichClient`)

Works immediately with **zero signup and zero API key** on the public free tier (`8 req/min`). If you hit `HTTP 429`, read the `Retry-After` response header first and wait before retrying — do **not** export placeholder keys or assume a purchase fixes temporary worker capacity.

Optional prepaid upgrade (`€19` one-time = `2,000` Pro calls = `€0.0095/call`, `120 req/min`, never expires, zero subscription, final price § 19 UStG):

```bash
# Voluntary checkout — prints the real approvalUrl plus the returned sessionId & claimToken
liebreich wallet agent-credits-19
# After completing checkout approval, claim using the exact values returned by that same checkout:
# liebreich claim <sessionId> <claimToken>
```

```python
from liebreich import LiebreichClient, LiebreichRateLimitError

client = LiebreichClient()  # starts free with no API key required

# 1. Global B2B Company, Tech-Stack (up to 75 fingerprints), GLEIF LEI/VAT & Live ATS Hiring Enrichment
try:
    company = client.enrich_company("stripe.com")
    print(company["companyProfile"]["name"], company["hiring"]["hiringVelocityBand"])
except LiebreichRateLimitError as exc:
    print(f"Rate limited — wait Retry-After={exc.retry_after}s before retrying")

# 2. 4-Pillar 360° EU Website Legal & Security Audit (GDPR + WCAG/BFSG + Imprint + Cyber)
audit = client.audit_website_360("https://liebreichsoftware.com")
print(audit["overallScore"], audit["overallGrade"])

# 3. Cryptographically Verify the Attached Ed25519 Proof (Online or Strictly Offline)
check = client.verify_attestation(audit)            # via POST /api/v1/verify-attestation
offline = client.verify_attestation(audit, offline=True)  # via /.well-known/jwks.json
assert check["valid"] and offline["valid"]

# 4. EU CRA Art. 14 / ENISA EUVD + CISA KEV + FIRST EPSS check (zero source egress, < 32 KiB guard)
cra = client.cra_enisa_check(
    ["CVE-2021-44228"],
    product_name="billing-service",
    has_formal_sbom=True,
    has_pinned_lockfile=True,
    has_cvd_policy=True,
    has_support_period_declared=True,
    has_update_signing=True,
    repo_hash="0123456789abcdef",  # optional anonymized 8-64 hex digest (header only)
)
print(cra["craScore"], cra["grade"], cra["activeExploitsCount"], cra["enisaSrpSubmissionApiAvailable"])

# 5. Wallet Telemetry (automatically parsed from X-Liebreich-Credits-Remaining)
print("Credits remaining:", client.credits_remaining)
```

---

## 2. Drop-In AI Agent Framework Adapters (OpenAI, Anthropic, LangChain, CrewAI)

Zero framework lock-in — export standard JSON tool schemas and dispatch calls safely with built-in **`HTTP 402` / `HTTP 429` graceful agent recovery**:

### OpenAI Chat Completions / Agents SDK
```python
from liebreich import LiebreichClient, agent_tools

client = LiebreichClient()
tools = agent_tools.openai_tools()  # or agent_tools.openai_responses_tools()

# Pass `tools` to client.chat.completions.create(model="...", messages=..., tools=tools)
# Then execute any model tool_call cleanly:
result = agent_tools.dispatch_tool_call(
    client,
    tool_name="enrich_b2b_company",
    arguments='{"domain": "sap.com"}',
    auto_checkout_on_402=True,  # automatically initiates €19 wallet top-up if credits hit 0
)
```

### Anthropic Claude Tool Use
```python
from liebreich import LiebreichClient, agent_tools

client = LiebreichClient()
tools = agent_tools.anthropic_tools(
    include=["enrich_b2b_company", "audit_nis2_supplier", "verify_attestation"]
)
# Pass `tools` directly to anthropic.Anthropic().messages.create(..., tools=tools)
```

### LangChain / LangGraph & CrewAI
```python
from liebreich import LiebreichClient, agent_tools

client = LiebreichClient()
lc_tools = agent_tools.langchain_tools(client)  # returns StructuredTool if langchain_core is installed
cr_tools = agent_tools.crewai_tools(client)     # returns BaseTool if crewai is installed
```

---

## 3. Headless AI Agent Commerce (`€19` Prepaid Wallet — Zero Forms)

```python
from liebreich import LiebreichClient, LiebreichPaymentRequiredError

client = LiebreichClient()  # free tier needs no API key

try:
    dossier = client.audit_nis2_supplier("deutsche-boerse.com")
except LiebreichPaymentRequiredError:
    # Step 1: Voluntary checkout creates a real approvalUrl + sessionId + claimToken
    checkout = client.start_agent_checkout(product_id="agent-credits-19")
    print("Approve payment here:", checkout["approvalUrl"])

    # Step 2: After payment approval, call claim with the EXACT values from this same checkout
    claimed = client.claim_agent_purchase(checkout["sessionId"], checkout["claimToken"])
    if claimed.get("status") == "awaiting_payment" or not claimed.get("apiKey"):
        print("Payment still pending — retry claim_agent_purchase later.")
    else:
        # `client.api_key` is activated in memory only once a real `apiKey` is returned.
        print("Purchase active; ready for authenticated calls.")
```

---

## 4. Built-in `liebreich` CLI

```bash
liebreich enrich stripe.com
liebreich audit https://example.com --json > report.json
liebreich verify report.json --offline
liebreich bfsg https://example.com
liebreich gdpr https://example.com
liebreich nis2 deutsche-boerse.com --hint 529900G3SW56SHYNPR95
liebreich vat IT00743110157
liebreich cve CVE-2021-44228
liebreich erechnung ./xrechnung-3.0.xml        # alias: liebreich erechnung-check ./xrechnung-3.0.xml
liebreich tenders --country DE --q cyber
liebreich wallet agent-credits-19
liebreich tools-schema --format openai
```

---

## 5. Complete Endpoint Coverage

| Method (`LiebreichClient`) | Endpoint | Ed25519 Proof | What It Does |
|---|---|---|---|
| `enrich_company(domain)` | `POST /api/v1/company-enrich` | Yes | 4-in-1 B2B company, tech stack (up to 75 fingerprints), LEI/VAT, contacts & ATS hiring velocity |
| `audit_website_360(url)` | `POST /api/v1/website-360-check` | Yes | 4-pillar GDPR + WCAG/BFSG + Imprint + Cyber audit |
| `audit_bfsg(url)` | `POST /api/v1/bfsg-check` | Yes | 26-rule WCAG 2.2 AA / EAA / § 14 BFSG auditor with HTML fixes |
| `audit_gdpr(url)` | `POST /api/v1/dsgvo-check` | Yes | GDPR / § 25 TDDDG pre-consent cookies, Google Fonts & US trackers |
| `audit_nis2_supplier(domain)` | `POST /api/v1/nis2-supplier-check` | Yes | 4-layer NIS2 (§ 30 BSIG) & EU DORA supplier KYB dossier |
| `validate_erechnung(payload)` | `POST /api/v1/erechnung-check` | Yes | XRechnung 3.0 (UBL/CII) & ZUGFeRD EN 16931 validator (RAM-only) — [Live web UI](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/) |
| `cra_enisa_check(...)` | `POST /api/v1/cra-enisa-check` | Yes | EU CRA Art. 14 readiness against ENISA EUVD, CISA KEV & FIRST EPSS (CVE IDs + booleans only, `< 32 KiB` pre-check) |
| `audit_domain(domain)` | `POST /api/v1/domain-audit` | — | RDAP, SPF 10-lookup, DMARC, CAA, TLS & HTTP security headers |
| `extract_impressum(domain)` | `POST /api/v1/impressum-check` | — | DACH § 5 DDG Impressum, CEO, VAT & Handelsregister extractor |
| `verify_vat_lei(query)` | `POST /api/v1/vat-lei-check` | — | Official EU Commission VIES VAT & GLEIF v1 ISO-17442 LEI |
| `triage_cve(cve_id)` | `POST /api/v1/cve-triage` | — | CISA KEV + FIRST EPSS + NIST NVD SLA patch triage |
| `list_tenders(...)` | `GET /api/v1/tenders` | — | Filterable pan-EU TED v3 & German DÖE public procurement feed |
| `verify_attestation(doc)` | `POST /api/v1/verify-attestation` | — | Online or offline (`/.well-known/jwks.json`) Ed25519 proof verifier |
| `start_agent_checkout(...)` | `POST /api/v1/agent/checkout` | — | Headless 1-tap Stripe checkout (€19 / 2,000 Pro calls) |
| `claim_agent_purchase(...)` | `POST /api/v1/agent/claim` | — | Exchange paid session + claim token for active API key in memory (`awaiting_payment` stays pending) |

---

## Production CI Gate & 2027 E-Invoicing Resources

- **Zero-Storage CI Regression Gate (`<= 16 KB` metadata, `0` XML uploads):** [E-Rechnung Release Gate (`99 €` / `199 €` / month, final price, § 19 UStG)](https://liebreichsoftware.com/de/e-rechnung-release-gate/)
- **Free Online Web Validator (German Server-RAM · up to 6 MB ZUGFeRD PDF / 2 MB XML · Zero Disk Storage · 26 Auto-Fix Rules) & KoSIT Report:** [XRechnung & ZUGFeRD EN 16931 Validator (`19 €` final price, § 19 UStG)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/) · [19 € Single-Error Diagnosis (0 upload)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung)
- **Rejected 2027 ERP Exports (`48h` diagnosis & fix):** [Germany E-Invoicing 2027 XRechnung / ZUGFeRD Fix](https://liebreichsoftware.com/en/germany-einvoicing-2027-xrechnung-fix/)
- **ERP Integrators & System Houses:** [Liebreich ERP Partner Program](https://liebreichsoftware.com/partner/#erp-partner)

---

## Ecosystem & Links

- **Remote MCP Server (`15` Tools) & Node CLI (`v1.6.3`):** [`Liebreich-Software/liebreich-mcp-compliance`](https://github.com/Liebreich-Software/liebreich-mcp-compliance) (`https://liebreichsoftware.com/api/v1/mcp`)
- **CI/CD GitHub Action Gate (`@v2` — CRA Art. 14, EU AI Act & KoSIT XRechnung 3.0.2):** [`Liebreich-Software/eu-compliance-action@v2`](https://github.com/Liebreich-Software/eu-compliance-action)
- **Open Compliance Benchmarks (190 German Corporations & Banks, CC-BY-4.0):** [`Liebreich-Software/german-corporate-compliance-benchmarks`](https://github.com/Liebreich-Software/german-corporate-compliance-benchmarks)
- **Public Ed25519 JWKS:** <https://liebreichsoftware.com/.well-known/jwks.json>
- **Interactive Verifier:** <https://liebreichsoftware.com/verify/>
- **Pricing (€19 Prepaid Wallet / €49/mo API Pro):** <https://liebreichsoftware.com/pricing/>
- **Atlassian `Runs on Atlassian` Connect-EOS `31.01.2027` Suite (`19/19` Live Forge Apps · `19/19` No-Login Sandboxes · `20%` Partner Margin):** [Connect-EOS `31.01.2027` Guide](https://liebreichsoftware.com/apps/connect-eos-2027-forge-migration/) · [20% DACH Partner Hub](https://liebreichsoftware.com/de/partner/atlassian/) · [A4 CISO/Admin Approval Sheet](https://liebreichsoftware.com/de/atlassian-freigabe/) · [VPAT 2.5](https://liebreichsoftware.com/trust/vpat/) · [Trust Center](https://liebreichsoftware.com/trust/) · [DORA Resilience Copilot](https://marketplace.atlassian.com/apps/1070319970/dora-resilience-copilot-eu-dora-nis2-ict-risk-engine) · [All 19 Forge Apps](https://liebreichsoftware.com/apps/)
- **8 Live Offline JetBrains Marketplace IDE Plugins (Zero Egress):** [XRechnung Lite (FREE · #37588 · `v1.0.4`)](https://plugins.jetbrains.com/plugin/37588-xrechnung-3-0--zugferd-validator-lite) · [XRechnung Pro (#37131 · `v2027.2.3`)](https://plugins.jetbrains.com/plugin/37131-xrechnung-3-0--zugferd-en-16931-live-validator) · [ZeroLeak Lite (#37739 · `v1.0.3`)](https://plugins.jetbrains.com/plugin/37739-zeroleak-secret--pii-guard-lite) · [ZeroLeak Pro (#37129 · `v2027.2.2`)](https://plugins.jetbrains.com/plugin/37129-zeroleak-secret--pii-guard) · [BFSG Lite (#37740 · `v1.0.3`)](https://plugins.jetbrains.com/plugin/37740-bfsg--wcag-2-2-aa-guard-lite) · [BFSG Pro (#37130 · `v2027.2.2`)](https://plugins.jetbrains.com/plugin/37130-bfsg--wcag-2-2-aa-live-guard) · [NIS2 & DORA Guard (#37721 · `v2027.2.2`)](https://plugins.jetbrains.com/plugin/37721-nis2--dora-live-compliance-guard) · [dbt Studio (#37929)](https://plugins.jetbrains.com/plugin/37929-dbt-studio)
- **German `01.01.2027` E-Invoice Tools & KoSIT Validator Report:** [Free Online Validator + 19 € KoSIT Validator Report (`XRechnung 3.0.2`) (§ 19 UStG, Zero-Storage)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/) · [100% Browser-Offline Validator](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-validator/) · [48h-Fixpaket (bis zu 5 Dateien · 390 € final, § 19 UStG)](https://liebreichsoftware.com/de/e-rechnung-48h-fix/) · [30+ Error & ERP Guides](https://liebreichsoftware.com/tools/de/xrechnung-fehler/)

## License

MIT © [Liebreich Software](https://liebreichsoftware.com)

---

## Direct Self-Serve Pricing & Air-Gapped Self-Host

- **Prepaid API & Agent Wallet (`€19` one-time, `2,000` Pro calls, never expires · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** [liebreichsoftware.com/pricing/?plan=agent-credits-19](https://liebreichsoftware.com/pricing/?plan=agent-credits-19)
- **API Pro (`€49/mo` or `€470.40/yr` Save 20% · `25,000` calls/mo, Ed25519 proofs, § 19 UStG):** [Monthly](https://liebreichsoftware.com/pricing/?plan=api-pro-49) · [Annual Save 20%](https://liebreichsoftware.com/pricing/?plan=api-pro-49&billing_interval=year)
- **Air-Gapped Self-Host Docker Kit (`€490/yr` Single · `€1,490/yr` Agency · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** [Liebreich-Software/liebreich-selfhost-kit](https://github.com/Liebreich-Software/liebreich-selfhost-kit) (KoSIT v1.6.3 E-Rechnung + Shopify ScriptTag Rescue)
- **All `80` Fixed-Price SKUs (`18` Stripe Payment Methods):** [liebreichsoftware.com/pricing/](https://liebreichsoftware.com/pricing/)
