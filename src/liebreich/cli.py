"""Zero-dependency `liebreich` CLI installed by `pip install liebreich`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__, agent_tools
from .client import LiebreichClient
from .exceptions import (
    LiebreichError,
    LiebreichPaymentRequiredError,
    LiebreichRateLimitError,
)

ERECHNUNG_FIX_HINT = "Rejected e-invoice? €19 Batch-25 GoBD ZIP / KoSIT v1.6.3 Report -> https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?paket=erechnung-batch25-19#batch25-root | Hosted API (€19 / 2,000 calls or €49/mo Pro, Ed25519 proof): https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=cli#instant-checkout | €390 48h export fix (final, § 19 UStG) -> https://liebreichsoftware.com/de/e-rechnung-48h-fix/ | Study: https://liebreichsoftware.com/studien/kosit-xrechnung-2027-validator-benchmark/ | No card? Run: liebreich quote api-pro-49 --year --out quote.pdf"
PASS_AUDITOR_HINT = "Local pre-check passed (0 bytes uploaded). Need hosted KoSIT v1.6.3 + Ed25519-signed GoBD audit proof? EN/DE: €19 / 2,000 calls or €49/mo Pro (final, § 19 UStG) -> https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#kosit-pro-panel | API: https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=cli#instant-checkout | No card? liebreich quote api-pro-49 --year --out quote.pdf (LIEBREICH_NO_HINTS=1 to silence)"


def _hints_enabled(quiet: bool = False) -> bool:
    import os
    if quiet:
        return False
    return os.environ.get("LIEBREICH_NO_HINTS", "").strip().lower() not in ("1", "true", "yes")


def _erechnung_rejected(data: dict[str, Any]) -> bool:
    raw_valid = data.get("valid", data.get("validEn16931"))
    if raw_valid is None:
        status = str(data.get("complianceStatus") or "").strip().upper()
        is_valid = status in ("VALID", "COMPLIANT", "PASS") if status else False
    elif isinstance(raw_valid, str):
        is_valid = raw_valid.strip().lower() in ("1", "true", "yes", "valid")
    else:
        is_valid = bool(raw_valid)
    errors = data.get("errors")
    if errors is None:
        errors = data.get("findings") or []
    error_count = len(errors) if isinstance(errors, list) else (1 if errors else 0)
    return (not is_valid) or error_count > 0


def _print_json(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _print_summary(cmd: str, data: dict[str, Any], credits_remaining: int | None) -> None:
    if cmd == "enrich":
        p = data.get("companyProfile") or {}
        inf = data.get("infrastructureAndSecurity") or {}
        h = data.get("hiring") or {}
        c = data.get("contacts") or {}
        print(f"=== B2B Enrichment: {p.get('name') or data.get('domain')} ({data.get('apexDomain') or data.get('domain')}) ===")
        reg = [x for x in (p.get("legalForm"), p.get("country"), f"LEI {p['lei']}" if p.get("lei") else None, f"VAT {p['vatId']}" if p.get("vatId") else None) if x]
        print(f"  Registry     : {' | '.join(reg) if reg else '—'}")
        print(f"  Mail & Cyber : {inf.get('mailProvider') or '—'} | DMARC={inf.get('dmarcPolicy') or '—'} | Security={inf.get('securityScore', '—')}/100 ({inf.get('securityGrade') or '—'})")
        techs = [t.get("name", "") for t in (data.get("techStack") or [])[:6] if isinstance(t, dict)]
        print(f"  Tech Stack   : {data.get('techStackCount', len(techs))} detected ({', '.join(techs) or '—'})")
        print(f"  ATS Hiring   : {h.get('hiringVelocityBand') or 'QUIET'} | {h.get('totalOpenRoles', 0)} open roles")
        if c.get("emails"):
            print(f"  Emails       : {', '.join(c['emails'])}")
        proof = data.get("proof")
        if isinstance(proof, dict):
            print(f"  Ed25519 Proof: kid={proof.get('kid')} sha256={str(proof.get('payloadSha256') or '')[:16]}...")
    elif cmd == "audit":
        pil = data.get("pillars") or {}
        print(f"=== 360° EU Website Audit: {data.get('url') or data.get('domain')} ===")
        print(f"  Overall      : {data.get('overallScore', '—')}/100 ({data.get('overallGrade', '—')}) | Findings: {data.get('totalFindingCount', 0)}")
        print(f"  GDPR / TDDDG : {(pil.get('dsgvo') or {}).get('score', '—')}/100 | WCAG/BFSG: {(pil.get('bfsg') or {}).get('score', '—')}/100 | Cyber: {(pil.get('cyber') or {}).get('score', '—')}/100")
        proof = data.get("proof")
        if isinstance(proof, dict):
            print(f"  Ed25519 Proof: kid={proof.get('kid')} sha256={str(proof.get('payloadSha256') or '')[:16]}...")
    elif cmd == "verify":
        ok = bool(data.get("valid"))
        print(f"=== Ed25519 Attestation Verification: {'VALID' if ok else 'INVALID'} ({data.get('status')}) ===")
        print(f"  Key ID (kid) : {data.get('kid') or '—'}")
        print(f"  Issued At    : {data.get('issuedAtIso') or '—'}")
        print(f"  Hash Match   : {data.get('hashMatch')} | Signature Valid: {data.get('signatureValid')}")
        if data.get("reason"):
            print(f"  Reason       : {data.get('reason')}")
    elif cmd == "wallet":
        print(f"=== Liebreich Headless Agent Checkout ({data.get('productId')}) ===")
        print(f"  Product      : {data.get('productName')} (€{data.get('amountEur')})")
        approval_url = data.get("approvalUrl")
        if approval_url:
            print(f"  Approval URL : {approval_url}")
        session_id = data.get("sessionId")
        claim_token = data.get("claimToken")
        if session_id and claim_token:
            print(f"  Session ID   : {session_id}")
            print(f"  Claim Token  : {claim_token}")
            print(
                "\n  After payment approval, call claim using the exact values returned above:\n"
                f"    liebreich claim {session_id} {claim_token}\n"
                "  (Python SDK: client.claim_agent_purchase(checkout['sessionId'], checkout['claimToken']))"
            )
    elif cmd == "claim":
        status = str(data.get("status") or "").strip().lower()
        has_api_key = isinstance(data.get("apiKey"), str) and bool(data["apiKey"].strip())
        if status == "awaiting_payment" or not has_api_key:
            print(f"=== Liebreich Purchase Claim: {status or 'awaiting_payment'} ===")
            print("  Payment is still pending — no API key is active yet.")
            print("  After completing checkout approval, retry claim_agent_purchase(session_id, claim_token) with the same checkout values.")
        else:
            print("=== Liebreich Purchase Claim: ACTIVE ===")
            print("  API key issued and active for this purchase (value not printed in text mode; use client.claim_agent_purchase(..., auto_set_api_key=True) or capture --json securely).")
    else:
        _print_json(data)

    if credits_remaining is not None:
        print(f"  [Wallet Credits Remaining: {credits_remaining}]")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="liebreich",
        description="Liebreich Software CLI — Global B2B Enrichment, EU Compliance & Ed25519 Attestation Verifier",
    )
    parser.add_argument("--version", action="version", version=f"liebreich {__version__}")
    parser.add_argument("--api-key", default=None, help="Optional Liebreich API key (defaults to LIEBREICH_API_KEY)")
    parser.add_argument("--base-url", default=None, help="Optional API base URL (defaults to https://liebreichsoftware.com)")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Output raw JSON payload")
    parser.add_argument("--quiet", action="store_true", help="Suppress optional hints on stderr (or LIEBREICH_NO_HINTS=1)")

    common_flags = argparse.ArgumentParser(add_help=False)
    common_flags.add_argument("--json", dest="as_json", action="store_true", default=argparse.SUPPRESS, help="Output raw JSON payload")
    common_flags.add_argument("--quiet", action="store_true", default=argparse.SUPPRESS, help="Suppress optional hints on stderr (or LIEBREICH_NO_HINTS=1)")

    sub = parser.add_subparsers(dest="command")

    for name, help_text in (
        ("enrich", "Global B2B company, tech-stack, LEI/VAT, contacts & ATS hiring enrichment"),
        ("audit", "4-pillar 360° EU website legal & security audit"),
        ("bfsg", "26-rule WCAG 2.2 AA / EAA / § 14 BFSG accessibility audit"),
        ("gdpr", "EU GDPR / § 25 TDDDG pre-consent cookies & remote Google Fonts audit"),
        ("domain", "SPF/DMARC/CAA, TLS, HTTP security headers & RDAP audit"),
        ("impressum", "DACH Impressum (§ 5 DDG) CEO, VAT & Handelsregister extractor"),
        ("vat", "Official EU VIES VAT & GLEIF ISO-17442 LEI verification"),
        ("cve", "CISA KEV + FIRST EPSS + NIST NVD CVE SLA triage"),
    ):
        p = sub.add_parser(name, parents=[common_flags], help=help_text)
        p.add_argument("target", help="Domain, URL, VAT/LEI, or CVE target")

    p_nis2 = sub.add_parser("nis2", parents=[common_flags], help="4-layer NIS2 & EU DORA supplier KYB dossier")
    p_nis2.add_argument("domain", help="Supplier domain name")
    p_nis2.add_argument("--hint", default=None, help="Optional EU VAT ID or 20-char LEI hint")

    p_xrl = sub.add_parser(
        "xrechnung-local",
        aliases=["xrechnung"],
        parents=[common_flags],
        help="100% ZERO-EGRESS offline XRechnung 3.0.2 / ZUGFeRD 2.3 / EN 16931 validator (file or dir, 0 network calls)",
    )
    p_xrl.add_argument("file", help="Path to local .xml, ZUGFeRD/Factur-X .pdf, or directory of invoices")
    p_xrl.add_argument("--profile", choices=("auto", "xrechnung-3.0", "en16931"), default="auto")
    p_xrl.add_argument("--format", dest="out_format", choices=("text", "json", "sarif"), default="text")
    p_xrl.add_argument("--out", default=None, help="Optional output file path for json/sarif report")

    p_zci = sub.add_parser(
        "zeroci",
        aliases=["ci-audit"],
        parents=[common_flags],
        help="100% ZERO-EGRESS offline ZeroCI-compatible GitHub Actions, Dockerfile & Compose security auditor",
    )
    p_zci.add_argument(
        "repo_pos",
        nargs="?",
        default=None,
        help="Workspace directory to audit (positional shorthand, default: current directory)",
    )
    p_zci.add_argument(
        "--repo",
        "-r",
        dest="repo_opt",
        default=None,
        help="Workspace directory to audit (overrides positional path; default: current directory)",
    )
    p_zci.add_argument("--format", "-f", dest="out_format", choices=("text", "json", "sarif"), default="text")
    p_zci.add_argument("--out", "-o", default=None, help="Optional output file path for json/sarif report")
    p_zci.add_argument("--fail-on", choices=("error", "warning", "info", "none"), default="error")
    p_zci.add_argument("--no-require-sha", action="store_true", help="Do not flag third-party Actions pinned to tags instead of 40-char SHA")

    p_mcp = sub.add_parser(
        "mcp",
        parents=[common_flags],
        help="Run zero-dependency stdio-to-Streamable-HTTP MCP bridge (uvx liebreich mcp)",
    )
    p_mcp.add_argument("--endpoint", default=None, help="Override remote MCP endpoint (default: https://liebreichsoftware.com/mcp)")
    p_mcp.add_argument("--timeout", type=float, default=30.0, help="HTTP request timeout in seconds (default: 30)")

    p_er = sub.add_parser(
        "erechnung",
        aliases=["erechnung-check"],
        parents=[common_flags],
        help="Validate local XRechnung XML or ZUGFeRD PDF in RAM (01.01.2027 EN 16931 check)",
    )
    p_er.add_argument("file", help="Path to .xml or .pdf e-invoice file")

    p_ten = sub.add_parser("tenders", parents=[common_flags], help="Query pan-EU TED v3 & German DÖE public procurement tenders")
    p_ten.add_argument("--sector", default="")
    p_ten.add_argument("--q", default="")
    p_ten.add_argument("--country", default="")
    p_ten.add_argument("--limit", type=int, default=20)

    p_ver = sub.add_parser("verify", parents=[common_flags], help="Verify an Ed25519 proof-carrying Liebreich JSON report")
    p_ver.add_argument("file", help="Path to signed JSON file, or '-' to read from stdin")
    p_ver.add_argument("--offline", action="store_true", help="Verify strictly offline against JWKS (requires cryptography)")
    p_ver.add_argument("--jwks", default=None, help="Optional local jwks.json path for air-gapped offline verification")

    p_qt = sub.add_parser("quote", parents=[common_flags], help="Download Ed25519-signed Corporate Net-14 Quote PDF (no card needed, § 19 UStG)")
    p_qt.add_argument("product_id", nargs="?", default="api-pro-49")
    p_qt.add_argument("--year", "--annual", dest="annual", action="store_true", help="Annual billing (Save 20%)")
    p_qt.add_argument("--lang", choices=("en", "de"), default="en")
    p_qt.add_argument("--out", default=None, help="Output PDF path")
    p_qt.add_argument("--quantity", type=int, default=1)

    p_wal = sub.add_parser("wallet", parents=[common_flags], help="Start 1-tap Stripe checkout (€19 = 2,000 Pro calls, never expires)")
    p_wal.add_argument("product_id", nargs="?", default="agent-credits-19")
    p_wal.add_argument("--target", default="")

    p_clm = sub.add_parser("claim", parents=[common_flags], help="Claim API key after payment approval using the checkout session_id and claim_token")
    p_clm.add_argument("session_id")
    p_clm.add_argument("claim_token")

    p_sch = sub.add_parser("tools-schema", parents=[common_flags], help="Export AI agent JSON tool schemas (OpenAI / Anthropic)")
    p_sch.add_argument("--format", choices=("openai", "openai-responses", "anthropic"), default="openai")

    return parser


def main(argv: Sequence[str] | None = None, *, client: LiebreichClient | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.command:
        parser.print_help()
        return 0

    if args.command in ("xrechnung-local", "xrechnung"):
        from . import xrechnung_local as xrl
        fp = Path(args.file)
        if not fp.exists():
            print(f"Error: path not found: {fp}", file=sys.stderr)
            return 2

        effective_fmt = "json" if (args.as_json and args.out_format == "text") else args.out_format

        if fp.is_dir():
            res = xrl.validate_directory(fp, profile=args.profile)
            file_results = res["results"]
            if not file_results:
                print(f"Error: no .xml or .pdf e-invoice files found in: {fp}", file=sys.stderr)
                return 2
            all_valid = bool(res["valid"])
        else:
            res = xrl.validate_file(fp, profile=args.profile)
            res["zeroEgress"] = True
            file_results = [res]
            all_valid = bool(res.get("valid"))

        if effective_fmt == "sarif":
            payload_text = json.dumps(xrl.build_sarif(file_results), ensure_ascii=False, indent=2)
            if args.out:
                out_p = Path(args.out)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(payload_text + "\n", encoding="utf-8")
            else:
                print(payload_text)
        elif effective_fmt == "json":
            payload_text = json.dumps(res, ensure_ascii=False, indent=2)
            if args.out:
                out_p = Path(args.out)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(payload_text + "\n", encoding="utf-8")
            else:
                print(payload_text)
        else:
            for item in file_results:
                status = "PASS" if item.get("valid") else "FAIL"
                print(f"=== Zero-Egress EN 16931 / XRechnung Check: {item.get('file')} -> {status} ===")
                print(
                    f"  Syntax / Profile : {item.get('syntax')} | {item.get('profile')} "
                    f"| Errors: {item.get('errorCount')} | Warnings: {item.get('warningCount')}"
                )
                for fd in item.get("findings") or []:
                    print(f"  [{fd.get('severity')}] {fd.get('rule_id')} ({fd.get('bt')}): {fd.get('message')}")
                    doc_url = fd.get("doc_url") or xrl.resolve_rule_doc_url(str(fd.get("rule_id") or ""), str(fd.get("bt") or ""))
                    print(f"    Docs: {doc_url}")

        if not all_valid:
            if _hints_enabled(args.quiet):
                print(ERECHNUNG_FIX_HINT, file=sys.stderr)
            return 1
        if _hints_enabled(args.quiet) and effective_fmt == "text":
            print(PASS_AUDITOR_HINT, file=sys.stderr)
        return 0

    if args.command in ("zeroci", "ci-audit"):
        from . import zeroci_local as zci
        repo_arg = args.repo_opt if args.repo_opt is not None else (args.repo_pos if args.repo_pos is not None else ".")
        repo_path = Path(repo_arg)
        if not repo_path.exists() or not repo_path.is_dir():
            print(f"Error: workspace directory not found: {repo_path}", file=sys.stderr)
            return 2

        report = zci.audit_ci_workspace_local(repo_path, require_sha=not args.no_require_sha)
        effective_fmt = "json" if (args.as_json and args.out_format == "text") else args.out_format
        summary = report["summary"]

        if effective_fmt == "sarif":
            payload_text = json.dumps(zci.build_zeroci_sarif(report), ensure_ascii=False, indent=2)
            if args.out:
                out_p = Path(args.out)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(payload_text + "\n", encoding="utf-8")
            else:
                print(payload_text)
        elif effective_fmt == "json":
            payload_text = json.dumps(report, ensure_ascii=False, indent=2)
            if args.out:
                out_p = Path(args.out)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(payload_text + "\n", encoding="utf-8")
            else:
                print(payload_text)
        else:
            if summary["status"] == "no_supported_files":
                print(
                    f"ZeroCI: status=no_supported_files score=N/A files=0 errors=0 warnings=0 info=0 "
                    f"(supported: {summary['supportedTargets']})",
                    file=sys.stderr,
                )
            else:
                print(
                    f"=== ZeroCI Offline CI/CD Security Audit: {repo_path} -> "
                    f"score={summary['score']}/100 files={summary['filesScanned']} "
                    f"errors={summary['errors']} warnings={summary['warnings']} ==="
                )
                for fd in report["findings"]:
                    print(f"  [{str(fd['severity']).upper()}] {fd['ruleId']} ({fd['file']}:{fd['line']}): {fd['message']}")
                    print(f"    Fix: {fd['remediation']}")
                print(f"  Full IDE Extension & Homebrew CLI: {zci.ZEROCI_PRODUCT_URL}")

        if summary["status"] == "no_supported_files":
            if effective_fmt != "text":
                print(
                    f"ZeroCI: status=no_supported_files score=N/A files=0 errors=0 warnings=0 info=0 "
                    f"(supported: {summary['supportedTargets']})",
                    file=sys.stderr,
                )
            return 2
        if zci.should_fail_zeroci(report, args.fail_on):
            return 1
        return 0

    if args.command == "mcp":
        from .mcp_bridge import run_stdio_mcp_bridge
        endpoint = args.endpoint
        if not endpoint and args.base_url:
            endpoint = f"{args.base_url.rstrip('/')}/mcp"
        return run_stdio_mcp_bridge(endpoint=endpoint, api_key=args.api_key, timeout_sec=args.timeout)

    if args.command == "tools-schema":
        if args.format == "openai":
            _print_json(agent_tools.openai_tools())
        elif args.format == "openai-responses":
            _print_json(agent_tools.openai_responses_tools())
        else:
            _print_json(agent_tools.anthropic_tools())
        return 0

    cli = client or LiebreichClient(api_key=args.api_key, base_url=args.base_url)

    try:
        cmd = args.command
        if cmd == "enrich":
            data = cli.enrich_company(args.target)
        elif cmd == "audit":
            data = cli.audit_website_360(args.target)
        elif cmd == "bfsg":
            data = cli.audit_bfsg(args.target)
        elif cmd == "gdpr":
            data = cli.audit_gdpr(args.target)
        elif cmd == "domain":
            data = cli.audit_domain(args.target)
        elif cmd == "impressum":
            data = cli.extract_impressum(args.target)
        elif cmd == "vat":
            data = cli.verify_vat_lei(args.target)
        elif cmd == "cve":
            data = cli.triage_cve(args.target)
        elif cmd == "nis2":
            data = cli.audit_nis2_supplier(args.domain, vat_or_lei_hint=args.hint)
        elif cmd in ("erechnung", "erechnung-check"):
            fp = Path(args.file)
            if not fp.is_file():
                print(f"Error: file not found: {fp}", file=sys.stderr)
                return 2
            data = cli.validate_erechnung(fp)
        elif cmd == "tenders":
            data = cli.list_tenders(sector=args.sector, q=args.q, country=args.country, limit=args.limit)
        elif cmd == "verify":
            raw_text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
            doc = json.loads(raw_text)
            jwks_doc = json.loads(Path(args.jwks).read_text(encoding="utf-8")) if args.jwks else None
            data = cli.verify_attestation(doc, offline=bool(args.offline or args.jwks), jwks=jwks_doc)
            if args.as_json:
                _print_json(data)
            else:
                _print_summary("verify", data, cli.credits_remaining)
            return 0 if data.get("valid") else 1
        elif cmd == "quote":
            q_art = cli.download_quote_pdf(
                args.product_id,
                billing_interval="year" if args.annual else "month",
                lang=args.lang,
                quantity=args.quantity,
            )
            out_path = Path(args.out or f"liebreich-quote-{args.product_id}{'-annual' if args.annual else ''}.pdf")
            tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
            tmp_path.write_bytes(q_art["bytes"])
            tmp_path.replace(out_path)
            meta = {
                "ok": True,
                "productId": args.product_id,
                "billingInterval": "year" if args.annual else "month",
                "lang": args.lang,
                "file": str(out_path),
                "bytes": len(q_art["bytes"]),
                "quoteRef": q_art.get("quoteRef"),
                "ed25519Kid": q_art.get("ed25519Kid"),
                "sha256": q_art.get("sha256"),
                "quoteUrl": q_art.get("quoteUrl"),
            }
            if args.as_json:
                _print_json(meta)
            else:
                print(f"Saved Ed25519-signed Quote PDF: {out_path} ({meta['bytes']} B)")
                print(f"  Ref / Key ID : {meta['quoteRef'] or '—'} | kid={meta['ed25519Kid'] or '—'}")
                print(f"  SHA-256      : {meta['sha256'] or '—'}")
            return 0
        elif cmd == "wallet":
            data = cli.start_agent_checkout(product_id=args.product_id, target=args.target)
        elif cmd == "claim":
            data = cli.claim_agent_purchase(args.session_id, args.claim_token)
        else:
            parser.print_help()
            return 2
    except LiebreichPaymentRequiredError as exc:
        print(f"HTTP 402 Payment Required ({exc.code}): {exc.message}", file=sys.stderr)
        if _hints_enabled(args.quiet):
            resume_note = " (zero-restart auto-resume)" if exc.bucket_auto_resume else ""
            print(
                "Instant Upgrade (<30s automated API key, zero human approval, KoSIT-validated ZUGFeRD 2.3 B2B invoice, final § 19 UStG):\n"
                f"  • 2,000 Prepaid Calls (€19 one-time, €0.0095/call{resume_note}): {exc.upgrade_url}\n"
                f"  • API Pro Annual · Save 20% (€470.40/yr, 25,000 calls/mo): {exc.annual_upgrade_url}\n"
                f"  • No corporate card? Ed25519 Quote PDF (Net-14): {exc.quote_pdf_url}\n"
                f"    (or run: liebreich quote api-pro-49 --year --out quote.pdf)\n"
                f"  • Net-14 B2B Invoice: {exc.corporate_invoice_url}\n"
                "  • CLI headless flow: liebreich wallet agent-credits-19 -> liebreich claim <session_id> <claim_token>",
                file=sys.stderr,
            )
        return 3
    except LiebreichRateLimitError as exc:
        retry_line = (
            f"Retry-After: {exc.retry_after}s"
            if exc.retry_after is not None
            else "Retry-After: wait briefly before retrying (header not provided)"
        )
        print(retry_line, file=sys.stderr)
        print(f"HTTP 429 Rate Limit ({exc.code}): {exc.message}", file=sys.stderr)
        if _hints_enabled(args.quiet):
            print(
                "Free public checks require no API key — wait for Retry-After before retrying. "
                "Note: purchasing credits does not fix temporary worker capacity limits.\n"
                "Optional voluntary upgrade (2,000 Pro calls at 120 req/min, €19 one-time, final § 19 UStG): "
                f"run 'liebreich wallet agent-credits-19' (or visit {exc.upgrade_url}) to get a real approvalUrl, "
                "then call 'claim_agent_purchase(session_id, claim_token)' with the exact sessionId and claimToken returned by that checkout. "
                "No card? run 'liebreich quote api-pro-49 --year --out quote.pdf'.",
                file=sys.stderr,
            )
        return 4
    except LiebreichError as exc:
        print(f"Error ({exc.code}): {exc.message}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.command in ("erechnung", "erechnung-check") and _erechnung_rejected(data) and _hints_enabled(args.quiet):
        print(ERECHNUNG_FIX_HINT, file=sys.stderr)

    if args.as_json:
        _print_json(data)
    else:
        _print_summary(args.command, data, cli.credits_remaining)
    return 0


def main_xrechnung(argv: Sequence[str] | None = None) -> int:
    """Dedicated `liebreich-xrechnung` console entrypoint for offline 2027 EN 16931 pre-flight checks."""
    raw = list(sys.argv[1:] if argv is None else argv)
    return main(["xrechnung-local", *raw])


def main_zeroci(argv: Sequence[str] | None = None) -> int:
    """Dedicated `liebreich-zeroci` console entrypoint for offline ZeroCI-compatible CI/CD security audits."""
    raw = list(sys.argv[1:] if argv is None else argv)
    return main(["zeroci", *raw])


if __name__ == "__main__":
    raise SystemExit(main())
