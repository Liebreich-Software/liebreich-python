# Security Policy — Liebreich Python SDK & Offline CLIs

## Security Architecture
- Zero mandatory dependencies (`Python 3.9+` pure standard library)
- Offline CLIs (`liebreich-xrechnung`, `liebreich-zeroci`) execute strictly locally with `0` network egress
- Opt-in HTTPS client (`LiebreichClient`) and `uvx liebreich mcp` stdio bridge connect only when explicitly invoked
- Offline cryptographic Ed25519 signature verification against `/.well-known/jwks.json` (`pip install "liebreich[crypto]"`)
- Symlink-safe directory traversal and XXE/DOCTYPE blocking in local XML/ZUGFeRD pre-flight checks

## Enterprise Procurement & Verification Pack
All primary security, privacy, and software-bill-of-materials artifacts are published directly (zero login required):

- **1-Page Zero-Egress Security & GDPR AVV Dossier (PDF, 97 KB):** [liebreich-zero-egress-security-avv-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf)
- **2-Page Enterprise CSA CAIQ-Lite v4.0.3 / ISO 27001 / DORA / GDPR Questionnaire (PDF, 125 KB):** [liebreich-enterprise-caiq-lite-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-enterprise-caiq-lite-2027.pdf)
- **CycloneDX 1.5 SBOM & Zero-Egress Proof Index (40 Artifacts, JSON):** [liebreich-sbom-index-2027.json](https://liebreichsoftware.com/assets/docs/liebreich-sbom-index-2027.json)
- **Ed25519 Public Verification Key (JWKS, `kid: lb-ed25519-50b16adf70182856`):** [/.well-known/jwks.json](https://liebreichsoftware.com/.well-known/jwks.json)
- **Security & Trust Center:** [https://liebreichsoftware.com/security.html](https://liebreichsoftware.com/security.html)

> **Transparency boundary:** Liebreich Software provides deterministic technical verification and honest CSA CAIQ-Lite self-assessments; we do not claim standalone vendor-level ISO/IEC 27001 or SOC 2 Type II certifications (full disclosure of all 124 controls, including all 7 `NO` controls with compensating measures, is published inside the 2-Page CAIQ-Lite PDF).

## Reporting a Vulnerability
Please **do not** open public GitHub issues containing exploit payloads, real customer invoices, personal data, or live API keys.

- **Private Security Contact:** `security@liebreichsoftware.com` (see also [https://liebreichsoftware.com/security.html](https://liebreichsoftware.com/security.html))
- **Target Acknowledgment:** Within `48` hours on business days
- **What to Include:** Repository (`Liebreich-Software/liebreich-python`), version/commit SHA, minimal anonymized reproduction steps, and expected vs. actual behavior.
