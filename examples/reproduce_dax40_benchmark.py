"""Reproduce empirical EU DORA & WCAG 2.2 AA (BFSG) checks on any domain list.

Matches the methodology of https://github.com/Liebreich-Software/german-corporate-compliance-benchmarks
"""

from __future__ import annotations

from liebreich import LiebreichClient

SAMPLE_DOMAINS = [
    "liebreichsoftware.com",
    "deutsche-boerse.com",
]


def main() -> None:
    client = LiebreichClient()
    for domain in SAMPLE_DOMAINS:
        report = client.audit_website_360(f"https://{domain}")
        pil = report.get("pillars") or {}
        verified = client.verify_attestation(report).get("valid") if "proof" in report else None
        print(
            f"{domain:25s} | 360={report.get('overallScore')}/100 ({report.get('overallGrade')}) "
            f"| WCAG={(pil.get('bfsg') or {}).get('score')} "
            f"| GDPR={(pil.get('dsgvo') or {}).get('score')} "
            f"| Cyber={(pil.get('cyber') or {}).get('score')} "
            f"| Ed25519={verified}"
        )


if __name__ == "__main__":
    main()
