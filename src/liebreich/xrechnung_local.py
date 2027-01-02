#!/usr/bin/env python3
"""Zero-Egress EN 16931 / XRechnung 3.0.2 / ZUGFeRD 2.3 CI/CD Validator.

Pure Python 3 standard-library engine (zero pip dependencies, zero JVM, zero external network
calls by default). Validates UBL 2.1 Invoice/CreditNote, UN/CEFACT CII CrossIndustryInvoice,
and embedded XML streams extracted directly from ZUGFeRD / Factur-X PDFs.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN, ROUND_HALF_UP
import glob
import json
import os
from pathlib import Path
import re
import sys
from typing import Any
import xml.etree.ElementTree as ET
import zlib

XRECHNUNG_3_0_SPEC_ID = "urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0"
ALLOWED_XRECHNUNG_TYPE_CODES = frozenset({"326", "380", "381", "384", "389", "875", "876", "877"})
SEPA_PAYMENT_CODES = frozenset({"30", "58", "59"})
ISO_4217_RE = re.compile(r"^[A-Z]{3}$")
ISO_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
LEITWEG_RE = re.compile(r"^(\d{2,12})(?:-([A-Za-z0-9]{1,30}))?-(\d{2})$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
IBAN_CLEAN_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$")
DTD_OR_ENTITY_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
CENT = Decimal("0.01")

VALIDATOR_URL = "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/"
KOSIT_REPORT_URL = "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#kosit-bridge-title"
DIAGNOSE_URL = "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung"
RULE_DOCS_URL = "https://liebreichsoftware.com/tools/de/xrechnung-fehler/"
FIX_PACK_URL = "https://liebreichsoftware.com/de/e-rechnung-48h-fix/"
BENCHMARK_STUDY_URL = "https://liebreichsoftware.com/studien/kosit-xrechnung-2027-validator-benchmark/"
PREPAID_19_URL = "https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=xrechnung-local#instant-checkout"
PRO_49_URL = "https://liebreichsoftware.com/pricing/?plan=api-pro-49&src=xrechnung-local#instant-checkout"
BATCH25_URL = "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?paket=erechnung-batch25-19#batch25-root"
XPTY0004_RULE_ID = "XPTY0004_SILENT_CRASH_GUARD"


def _hints_enabled() -> bool:
    return os.environ.get("LIEBREICH_NO_HINTS", "").strip().lower() not in ("1", "true", "yes")


def build_hosted_meta(engine: str = "local-preflight-zero-egress") -> dict[str, Any]:
    is_local = engine == "local-preflight-zero-egress"
    return {
        "engine": engine,
        "hostedCertification": {
            "engine": "KoSIT v1.6.3 + Ed25519 Signed GoBD Audit Proof (German RAM-only, 0 disk storage)",
            "noteEn": (
                "Local pre-check omits full KoSIT v1.6.3 Schematron & Ed25519 GoBD audit proof. Hosted API: €19 / 2,000 calls or €49/mo Pro (final, § 19 UStG)."
                if is_local
                else "Need Batch-25 GoBD audit proof, 2,000 Pro calls (€19), or €49/mo API Pro (final, § 19 UStG)?"
            ),
            "noteDe": (
                "Lokale Vorprüfung ohne KoSIT-v1.6.3-Schematron & Ed25519-GoBD-Nachweis. Hosted-API: 19 € / 2.000 Calls oder 49 €/Mo Pro (Endpreis, § 19 UStG)."
                if is_local
                else "25er-Batch-GoBD-Nachweis, 2.000 Pro-Calls (19 €) oder 49 €/Mo API Pro (Endpreis, § 19 UStG)."
            ),
            "prepaidUrl": PREPAID_19_URL,
            "proUrl": PRO_49_URL,
            "batch25Url": BATCH25_URL,
            "benchmarkStudyUrl": BENCHMARK_STUDY_URL,
            "benchmarkStudyEnUrl": f"{BENCHMARK_STUDY_URL}?lang=en",
            "quoteCli": "liebreich quote api-pro-49 --year --out quote.pdf",
        },
    }


def _scan_xpty0004_silent_crash(root: ET.Element, root_local: str) -> list[Finding]:
    """Fail-closed zero-egress scan for KoSIT v1.6.3 XPTY0004 repeated-element crashes (validator#214)."""
    out: list[Finding] = []

    def _kids(el: ET.Element, name: str) -> list[ET.Element]:
        return [c for c in el if _local_name(c.tag) == name]

    def _first(el: ET.Element, name: str) -> ET.Element | None:
        for c in el:
            if _local_name(c.tag) == name:
                return c
        return None

    if root_local in ("Invoice", "CreditNote"):
        for sup in _kids(root, "AccountingSupplierParty"):
            for party in _kids(sup, "Party"):
                les = _kids(party, "PartyLegalEntity")
                if len(les) > 1:
                    out.append(Finding(XPTY0004_RULE_ID, "ERROR", "BT-27", "KoSIT v1.6.3 XPTY0004 silent-crash risk (BR-06)", f"Seller cac:PartyLegalEntity appears {len(les)}x (EN 16931 max: 1).", "Keep exactly one <cac:PartyLegalEntity> (BT-27) under AccountingSupplierParty/Party."))
        for cust in _kids(root, "AccountingCustomerParty"):
            for party in _kids(cust, "Party"):
                les = _kids(party, "PartyLegalEntity")
                if len(les) > 1:
                    out.append(Finding(XPTY0004_RULE_ID, "ERROR", "BT-44", "KoSIT v1.6.3 XPTY0004 silent-crash risk (BR-07)", f"Buyer cac:PartyLegalEntity appears {len(les)}x (EN 16931 max: 1).", "Keep exactly one <cac:PartyLegalEntity> (BT-44) under AccountingCustomerParty/Party."))
        doc_periods = _kids(root, "InvoicePeriod")
        if len(doc_periods) > 1:
            out.append(Finding(XPTY0004_RULE_ID, "ERROR", "BT-73/BT-74", "KoSIT v1.6.3 XPTY0004 silent-crash risk (PEPPOL-EN16931-R110/R111)", f"Header cac:InvoicePeriod appears {len(doc_periods)}x (max: 1).", "Keep at most one document-level <cac:InvoicePeriod> (BG-14)."))
        line_tag = "CreditNoteLine" if root_local == "CreditNote" else "InvoiceLine"
        for line in _kids(root, line_tag):
            for item in _kids(line, "Item"):
                for prop in _kids(item, "AdditionalItemProperty"):
                    vals = _kids(prop, "Value")
                    if len(vals) > 1:
                        out.append(Finding(XPTY0004_RULE_ID, "ERROR", "BT-161", "KoSIT v1.6.3 XPTY0004 silent-crash risk (BR-DE-CVD-05)", f"cbc:Value inside AdditionalItemProperty appears {len(vals)}x (max: 1).", "Emit one <cbc:Value> (BT-161) per AdditionalItemProperty."))
    elif root_local == "CrossIndustryInvoice":
        tx = _first(root, "SupplyChainTradeTransaction")
        if tx is not None:
            for line in _kids(tx, "IncludedSupplyChainTradeLineItem"):
                agr = _first(line, "SpecifiedLineTradeAgreement")
                if agr is not None:
                    for gross in _kids(agr, "GrossPriceProductTradePrice"):
                        gc = _kids(gross, "ChargeAmount")
                        if len(gc) > 1:
                            out.append(Finding(XPTY0004_RULE_ID, "ERROR", "BT-148", "KoSIT v1.6.3 XPTY0004 silent-crash risk (PEPPOL-EN16931-R046)", f"GrossPriceProductTradePrice/ram:ChargeAmount appears {len(gc)}x (max: 1).", "Keep at most one <ram:ChargeAmount> (BT-148) in GrossPriceProductTradePrice."))
                        allows = _kids(gross, "AppliedTradeAllowanceCharge")
                        if len(allows) > 1:
                            out.append(Finding(XPTY0004_RULE_ID, "ERROR", "BT-147", "KoSIT v1.6.3 XPTY0004 silent-crash risk (PEPPOL-EN16931-R046)", f"GrossPriceProductTradePrice/ram:AppliedTradeAllowanceCharge appears {len(allows)}x (max: 1).", "Consolidate multiple BT-147 discounts into one ActualAmount or move to BG-27."))
                    for net in _kids(agr, "NetPriceProductTradePrice"):
                        nc = _kids(net, "ChargeAmount")
                        if len(nc) > 1:
                            out.append(Finding(XPTY0004_RULE_ID, "ERROR", "BT-146", "KoSIT v1.6.3 XPTY0004 silent-crash risk (PEPPOL-EN16931-R046/R120)", f"NetPriceProductTradePrice/ram:ChargeAmount appears {len(nc)}x (max: 1).", "Keep exactly one <ram:ChargeAmount> (BT-146) in NetPriceProductTradePrice."))
                lset = _first(line, "SpecifiedLineTradeSettlement")
                if lset is not None:
                    for summ in _kids(lset, "SpecifiedTradeSettlementLineMonetarySummation"):
                        lt = _kids(summ, "LineTotalAmount")
                        if len(lt) > 1:
                            out.append(Finding(XPTY0004_RULE_ID, "ERROR", "BT-131", "KoSIT v1.6.3 XPTY0004 silent-crash risk (PEPPOL-EN16931-R120)", f"LineTotalAmount appears {len(lt)}x in line summation (max: 1).", "Keep exactly one <ram:LineTotalAmount> (BT-131) per line."))
                prod = _first(line, "SpecifiedTradeProduct")
                if prod is not None:
                    for ch in _kids(prod, "ApplicableProductCharacteristic"):
                        vals = _kids(ch, "Value")
                        if len(vals) > 1:
                            out.append(Finding(XPTY0004_RULE_ID, "ERROR", "BT-161", "KoSIT v1.6.3 XPTY0004 silent-crash risk (BR-DE-CVD-05)", f"ram:Value inside ApplicableProductCharacteristic appears {len(vals)}x (max: 1).", "Emit one <ram:Value> (BT-161) per ApplicableProductCharacteristic."))
    return out

RULE_DOC_URLS: dict[str, str] = {
    "BR-CO-10": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/",
    "BR-CO-11": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/",
    "BR-CO-12": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/",
    "BR-CO-13": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/",
    "BR-CO-14": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/",
    "BR-CO-15": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-15/",
    "BR-CO-16": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/",
    "BR-S-08": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-s-08/",
    "BR-S-09": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/",
    "BR-CO-17": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-17/",
    "BR-DE-1": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-1-zahlungsbedingungen/",
    "BR-DE-01": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-1-zahlungsbedingungen/",
    "BR-DE-18": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-1-zahlungsbedingungen/",
    "IBAN-MOD97": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-1-zahlungsbedingungen/",
    "BR-DE-2": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-2-verkaeufer-kontakt/",
    "BR-DE-02": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-2-verkaeufer-kontakt/",
    "BR-DE-5": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-2-verkaeufer-kontakt/",
    "BR-DE-6": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-2-verkaeufer-kontakt/",
    "BR-DE-7": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-2-verkaeufer-kontakt/",
    "BR-DE-15": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/",
    "BR-DE-15-CHECKSUM": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/",
    "BR-DE-21": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-21/",
    "NO_SCENARIO_MATCHED": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-21/",
    "PEPPOL-EN16931-R008": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/peppol-en16931-r008/",
    "R008": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/peppol-en16931-r008/",
    "ZUGFERD-NO-XML": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/",
    "ZUGFERD-PDF-NO-XML": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/",
    "ZUGFERD-XML-MISSING": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/",
    "PDF/A-3": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/",
    "DATEV": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/",
    "LEXWARE": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/",
    "SEVDESK": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/",
    "PFLICHT-2027": "https://liebreichsoftware.com/tools/de/xrechnung-fehler/pflicht-2027-800000-euro-check/",
}


def resolve_rule_doc_url(rule_id: str, context: str = "") -> str:
    """Resolve an EN 16931 / XRechnung / ZUGFeRD rule ID to its contextual documentation URL."""
    code = str(rule_id or "").strip().upper()
    ctx = f"{code} {str(context or '').strip().upper()}"
    if code in RULE_DOC_URLS:
        return RULE_DOC_URLS[code]
    if code.startswith("BR-DE-15") or "LEITWEG" in ctx:
        return RULE_DOC_URLS["BR-DE-15"]
    if code.startswith("BR-DE-21") or "NOSCENARIOMATCHED" in ctx or "NO SCENARIO MATCHED" in ctx or "CUSTOMIZATIONID" in ctx:
        return RULE_DOC_URLS["BR-DE-21"]
    if "R008" in code or "EMPTY ELEMENT" in ctx or "LEERES XML" in ctx:
        return RULE_DOC_URLS["PEPPOL-EN16931-R008"]
    if code.startswith("BR-DE-23"):
        return RULE_DOC_URLS["BR-DE-1"]
    if any(tok in ctx for tok in ("ZUGFERD", "FACTUR-X", "FACTURX", "PDF/A-3", "PDFA3")):
        return RULE_DOC_URLS["PDF/A-3"]
    if any(tok in ctx for tok in ("DATEV", "LEXWARE", "SEVDESK")):
        return RULE_DOC_URLS["DATEV"]
    if "PFLICHT-2027" in ctx or "800000" in ctx:
        return RULE_DOC_URLS["PFLICHT-2027"]
    return RULE_DOCS_URL


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str  # "ERROR" | "WARNING"
    bt: str
    title: str
    message: str
    remediation: str
    expected: str = ""
    actual: str = ""


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _find_child(elem: ET.Element | None, *names: str) -> ET.Element | None:
    if elem is None:
        return None
    for child in elem:
        if _local_name(child.tag) in names:
            return child
    return None


def _find_children(elem: ET.Element | None, *names: str) -> list[ET.Element]:
    if elem is None:
        return []
    return [child for child in elem if _local_name(child.tag) in names]


def _find_path(elem: ET.Element | None, path: list[str]) -> ET.Element | None:
    cur = elem
    for step in path:
        if cur is None:
            return None
        cur = _find_child(cur, step)
    return cur


def _text(elem: ET.Element | None) -> str:
    if elem is None or elem.text is None:
        return ""
    return elem.text.strip()


def _parse_decimal(raw: str) -> Decimal | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        val = Decimal(cleaned)
    except InvalidOperation:
        return None
    if not val.is_finite():
        return None
    return val


def _round2_modes(val: Decimal) -> tuple[Decimal, Decimal]:
    return (
        val.quantize(CENT, rounding=ROUND_HALF_UP),
        val.quantize(CENT, rounding=ROUND_HALF_EVEN),
    )


def _norm_rate(val: Decimal | None) -> Decimal | None:
    if val is None:
        return None
    return val.quantize(CENT, rounding=ROUND_HALF_UP)


def _fmt_money(val: Decimal | None) -> str:
    if val is None:
        return "—"
    return f"{val.quantize(CENT, rounding=ROUND_HALF_UP):.2f}"


def _valid_iso_date(raw: str) -> bool:
    s = raw.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        try:
            datetime.strptime(s, "%Y-%m-%d")
            return True
        except ValueError:
            return False
    if re.fullmatch(r"\d{8}", s):
        try:
            datetime.strptime(s, "%Y%m%d")
            return True
        except ValueError:
            return False
    return False


def validate_leitweg_id(raw: str) -> tuple[bool, bool, str, str]:
    """Validate German public-sector Leitweg-ID via ISO 7064 Mod 97-10.

    Returns (looks_like_leitweg, is_valid, expected_check_digit, provided_check_digit).
    """
    value = raw.strip()
    m = LEITWEG_RE.match(value)
    if not m:
        return False, False, "", ""
    grob, fein, provided = m.group(1), m.group(2) or "", m.group(3)
    base_str = (grob + fein).upper()
    digits: list[str] = []
    for ch in base_str:
        if ch.isdigit():
            digits.append(ch)
        elif "A" <= ch <= "Z":
            digits.append(str(ord(ch) - 55))
        else:
            return True, False, "", provided
    numeric = int("".join(digits) + "00")
    check = 98 - (numeric % 97)
    expected = f"{check:02d}"
    return True, (provided == expected), expected, provided


def validate_iban(raw: str) -> bool:
    cleaned = re.sub(r"\s+", "", raw.strip().upper())
    if not IBAN_CLEAN_RE.match(cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(ch if ch.isdigit() else str(ord(ch) - 55) for ch in rearranged)
    return int(expanded) % 97 == 1


def extract_xml_from_pdf(pdf_bytes: bytes) -> bytes | None:
    """Extract embedded ZUGFeRD / Factur-X / XRechnung XML from raw PDF bytes (pure stdlib)."""
    # 1) Plain embedded XML directly inside PDF stream
    for marker_start, marker_end in [
        (b"<rsm:CrossIndustryInvoice", b"</rsm:CrossIndustryInvoice>"),
        (b"<CrossIndustryInvoice", b"</CrossIndustryInvoice>"),
        (b"<ubl:Invoice", b"</ubl:Invoice>"),
        (b"<Invoice", b"</Invoice>"),
    ]:
        idx = pdf_bytes.find(marker_start)
        if idx != -1:
            end_idx = pdf_bytes.find(marker_end, idx)
            if end_idx != -1:
                xml_start = pdf_bytes.rfind(b"<?xml", max(0, idx - 256), idx)
                start = xml_start if xml_start != -1 else idx
                return pdf_bytes[start : end_idx + len(marker_end)]

    # 2) FlateDecode compressed streams inside PDF
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.DOTALL):
        raw_stream = match.group(1)
        for candidate in (raw_stream,):
            try:
                decompressed = zlib.decompress(candidate)
            except zlib.error:
                continue
            if b"CrossIndustryInvoice" in decompressed or b"<Invoice" in decompressed or b":Invoice" in decompressed:
                return decompressed.strip()
    return None


def _extract_ubl(root: ET.Element) -> dict[str, Any]:
    local_root = _local_name(root.tag)
    is_credit_note = local_root == "CreditNote"
    line_tag = "CreditNoteLine" if is_credit_note else "InvoiceLine"
    type_tag = "CreditNoteTypeCode" if is_credit_note else "InvoiceTypeCode"

    supplier_party = _find_path(root, ["AccountingSupplierParty", "Party"])
    customer_party = _find_path(root, ["AccountingCustomerParty", "Party"])
    supplier_addr = _find_child(supplier_party, "PostalAddress")
    customer_addr = _find_child(customer_party, "PostalAddress")
    supplier_contact = _find_child(supplier_party, "Contact")

    seller_vat = ""
    seller_tax = ""
    for tax_scheme in _find_children(supplier_party, "PartyTaxScheme"):
        cid = _text(_find_child(tax_scheme, "CompanyID"))
        scheme_id = _text(_find_path(tax_scheme, ["TaxScheme", "ID"])).upper()
        if scheme_id == "VAT" and cid:
            seller_vat = cid
        elif cid and not seller_tax:
            seller_tax = cid

    payment_means = _find_child(root, "PaymentMeans")
    pm_code = _text(_find_child(payment_means, "PaymentMeansCode"))
    payee_iban = _text(_find_path(payment_means, ["PayeeFinancialAccount", "ID"]))

    doc_allowances = Decimal("0")
    doc_charges = Decimal("0")
    doc_allowance_charges: list[tuple[bool, str, Decimal | None, Decimal | None]] = []
    for ac in _find_children(root, "AllowanceCharge"):
        ind = _text(_find_child(ac, "ChargeIndicator")).lower()
        amt = _parse_decimal(_text(_find_child(ac, "Amount")))
        ac_cat = _text(_find_path(ac, ["TaxCategory", "ID"])).upper()
        ac_rate = _norm_rate(_parse_decimal(_text(_find_path(ac, ["TaxCategory", "Percent"]))))
        if amt is not None:
            if ind in ("true", "1"):
                doc_charges += amt
                doc_allowance_charges.append((True, ac_cat, ac_rate, amt))
            elif ind in ("false", "0"):
                doc_allowances += amt
                doc_allowance_charges.append((False, ac_cat, ac_rate, amt))

    line_amounts: list[Decimal] = []
    line_vat_items: list[tuple[str, Decimal | None, Decimal | None]] = []
    line_nodes = _find_children(root, line_tag)
    for ln in line_nodes:
        amt = _parse_decimal(_text(_find_child(ln, "LineExtensionAmount")))
        if amt is not None:
            line_amounts.append(amt)
        ln_cat = _text(_find_path(ln, ["Item", "ClassifiedTaxCategory", "ID"])).upper()
        ln_rate = _norm_rate(_parse_decimal(_text(_find_path(ln, ["Item", "ClassifiedTaxCategory", "Percent"]))))
        line_vat_items.append((ln_cat, ln_rate, amt))

    tax_total_node = _find_child(root, "TaxTotal")
    tax_total_amount = _parse_decimal(_text(_find_child(tax_total_node, "TaxAmount")))
    vat_breakdowns: list[dict[str, Any]] = []
    for sub in _find_children(tax_total_node, "TaxSubtotal"):
        taxable = _parse_decimal(_text(_find_child(sub, "TaxableAmount")))
        tax_amt = _parse_decimal(_text(_find_child(sub, "TaxAmount")))
        cat = _find_child(sub, "TaxCategory")
        cat_code = _text(_find_child(cat, "ID"))
        rate = _parse_decimal(_text(_find_child(cat, "Percent")))
        vat_breakdowns.append(
            {"category": cat_code, "rate": rate, "taxable": taxable, "tax_amount": tax_amt}
        )

    monetary = _find_child(root, "LegalMonetaryTotal")
    return {
        "syntax": "UBL 2.1",
        "customization_id": _text(_find_child(root, "CustomizationID")),
        "invoice_number": _text(_find_child(root, "ID")),
        "issue_date": _text(_find_child(root, "IssueDate")),
        "type_code": _text(_find_child(root, type_tag)),
        "currency": _text(_find_child(root, "DocumentCurrencyCode")),
        "buyer_reference": _text(_find_child(root, "BuyerReference")),
        "seller_name": _text(_find_path(supplier_party, ["PartyLegalEntity", "RegistrationName"]))
        or _text(_find_path(supplier_party, ["PartyName", "Name"])),
        "seller_city": _text(_find_child(supplier_addr, "CityName")),
        "seller_postcode": _text(_find_child(supplier_addr, "PostalZone")),
        "seller_country": _text(_find_path(supplier_addr, ["Country", "IdentificationCode"])),
        "seller_vat_id": seller_vat,
        "seller_tax_id": seller_tax,
        "has_seller_contact": supplier_contact is not None,
        "seller_contact_name": _text(_find_child(supplier_contact, "Name")),
        "seller_contact_phone": _text(_find_child(supplier_contact, "Telephone")),
        "seller_contact_email": _text(_find_child(supplier_contact, "ElectronicMail")),
        "buyer_name": _text(_find_path(customer_party, ["PartyLegalEntity", "RegistrationName"]))
        or _text(_find_path(customer_party, ["PartyName", "Name"])),
        "buyer_city": _text(_find_child(customer_addr, "CityName")),
        "buyer_postcode": _text(_find_child(customer_addr, "PostalZone")),
        "buyer_country": _text(_find_path(customer_addr, ["Country", "IdentificationCode"])),
        "has_payment_means": payment_means is not None,
        "payment_means_code": pm_code,
        "payee_iban": payee_iban,
        "line_count": len(line_nodes),
        "line_amounts": line_amounts,
        "line_vat_items": line_vat_items,
        "doc_allowance_charges": doc_allowance_charges,
        "computed_doc_allowances": doc_allowances,
        "computed_doc_charges": doc_charges,
        "vat_breakdowns": vat_breakdowns,
        "line_extension_total": _parse_decimal(_text(_find_child(monetary, "LineExtensionAmount"))),
        "allowance_total": _parse_decimal(_text(_find_child(monetary, "AllowanceTotalAmount"))),
        "charge_total": _parse_decimal(_text(_find_child(monetary, "ChargeTotalAmount"))),
        "tax_exclusive_total": _parse_decimal(_text(_find_child(monetary, "TaxExclusiveAmount"))),
        "tax_total": tax_total_amount,
        "tax_inclusive_total": _parse_decimal(_text(_find_child(monetary, "TaxInclusiveAmount"))),
        "prepaid_amount": _parse_decimal(_text(_find_child(monetary, "PrepaidAmount"))),
        "payable_rounding": _parse_decimal(_text(_find_child(monetary, "PayableRoundingAmount"))),
        "payable_amount": _parse_decimal(_text(_find_child(monetary, "PayableAmount"))),
    }


def _extract_cii(root: ET.Element) -> dict[str, Any]:
    ctx = _find_child(root, "ExchangedDocumentContext")
    doc = _find_child(root, "ExchangedDocument")
    tx = _find_child(root, "SupplyChainTradeTransaction")
    agreement = _find_child(tx, "ApplicableHeaderTradeAgreement")
    settlement = _find_child(tx, "ApplicableHeaderTradeSettlement")

    seller = _find_child(agreement, "SellerTradeParty")
    buyer = _find_child(agreement, "BuyerTradeParty")
    seller_addr = _find_child(seller, "PostalTradeAddress")
    buyer_addr = _find_child(buyer, "PostalTradeAddress")
    seller_contact = _find_child(seller, "DefinedTradeContact")

    seller_vat = ""
    seller_tax = ""
    for reg in _find_children(seller, "SpecifiedTaxRegistration"):
        id_node = _find_child(reg, "ID")
        cid = _text(id_node)
        scheme = (id_node.attrib.get("schemeID", "") if id_node is not None else "").upper()
        if scheme == "VA" and cid:
            seller_vat = cid
        elif cid and not seller_tax:
            seller_tax = cid

    payment_means = _find_child(settlement, "SpecifiedTradeSettlementPaymentMeans")
    pm_code = _text(_find_child(payment_means, "TypeCode"))
    payee_iban = _text(_find_path(payment_means, ["PayeePartyCreditorFinancialAccount", "IBANID"]))

    doc_allowances = Decimal("0")
    doc_charges = Decimal("0")
    doc_allowance_charges: list[tuple[bool, str, Decimal | None, Decimal | None]] = []
    for ac in _find_children(settlement, "SpecifiedTradeAllowanceCharge"):
        ind_node = _find_path(ac, ["ChargeIndicator", "Indicator"])
        ind = _text(ind_node).lower()
        amt = _parse_decimal(_text(_find_child(ac, "ActualAmount")))
        ac_cat = _text(_find_path(ac, ["CategoryTradeTax", "CategoryCode"])).upper()
        ac_rate = _norm_rate(_parse_decimal(_text(_find_path(ac, ["CategoryTradeTax", "RateApplicablePercent"]))))
        if amt is not None:
            if ind in ("true", "1"):
                doc_charges += amt
                doc_allowance_charges.append((True, ac_cat, ac_rate, amt))
            elif ind in ("false", "0"):
                doc_allowances += amt
                doc_allowance_charges.append((False, ac_cat, ac_rate, amt))

    line_nodes = _find_children(tx, "IncludedSupplyChainTradeLineItem")
    line_amounts: list[Decimal] = []
    line_vat_items: list[tuple[str, Decimal | None, Decimal | None]] = []
    for ln in line_nodes:
        amt = _parse_decimal(
            _text(_find_path(ln, ["SpecifiedLineTradeSettlement", "SpecifiedTradeSettlementLineMonetarySummation", "LineTotalAmount"]))
        )
        if amt is not None:
            line_amounts.append(amt)
        ln_cat = _text(_find_path(ln, ["SpecifiedLineTradeSettlement", "ApplicableTradeTax", "CategoryCode"])).upper()
        ln_rate = _norm_rate(_parse_decimal(_text(_find_path(ln, ["SpecifiedLineTradeSettlement", "ApplicableTradeTax", "RateApplicablePercent"]))))
        line_vat_items.append((ln_cat, ln_rate, amt))

    vat_breakdowns: list[dict[str, Any]] = []
    for tax in _find_children(settlement, "ApplicableTradeTax"):
        vat_breakdowns.append(
            {
                "category": _text(_find_child(tax, "CategoryCode")),
                "rate": _parse_decimal(_text(_find_child(tax, "RateApplicablePercent"))),
                "taxable": _parse_decimal(_text(_find_child(tax, "BasisAmount"))),
                "tax_amount": _parse_decimal(_text(_find_child(tax, "CalculatedAmount"))),
            }
        )

    monetary = _find_child(settlement, "SpecifiedTradeSettlementHeaderMonetarySummation")
    return {
        "syntax": "UN/CEFACT CII",
        "customization_id": _text(_find_path(ctx, ["GuidelineSpecifiedDocumentContextParameter", "ID"])),
        "invoice_number": _text(_find_child(doc, "ID")),
        "issue_date": _text(_find_path(doc, ["IssueDateTime", "DateTimeString"])),
        "type_code": _text(_find_child(doc, "TypeCode")),
        "currency": _text(_find_child(settlement, "InvoiceCurrencyCode")),
        "buyer_reference": _text(_find_child(agreement, "BuyerReference")),
        "seller_name": _text(_find_child(seller, "Name")),
        "seller_city": _text(_find_child(seller_addr, "CityName")),
        "seller_postcode": _text(_find_child(seller_addr, "PostcodeCode")),
        "seller_country": _text(_find_child(seller_addr, "CountryID")),
        "seller_vat_id": seller_vat,
        "seller_tax_id": seller_tax,
        "has_seller_contact": seller_contact is not None,
        "seller_contact_name": _text(_find_child(seller_contact, "PersonName"))
        or _text(_find_child(seller_contact, "DepartmentName")),
        "seller_contact_phone": _text(_find_path(seller_contact, ["TelephoneUniversalCommunication", "CompleteNumber"])),
        "seller_contact_email": _text(_find_path(seller_contact, ["EmailURIUniversalCommunication", "URIID"])),
        "buyer_name": _text(_find_child(buyer, "Name")),
        "buyer_city": _text(_find_child(buyer_addr, "CityName")),
        "buyer_postcode": _text(_find_child(buyer_addr, "PostcodeCode")),
        "buyer_country": _text(_find_child(buyer_addr, "CountryID")),
        "has_payment_means": payment_means is not None,
        "payment_means_code": pm_code,
        "payee_iban": payee_iban,
        "line_count": len(line_nodes),
        "line_amounts": line_amounts,
        "line_vat_items": line_vat_items,
        "doc_allowance_charges": doc_allowance_charges,
        "computed_doc_allowances": doc_allowances,
        "computed_doc_charges": doc_charges,
        "vat_breakdowns": vat_breakdowns,
        "line_extension_total": _parse_decimal(_text(_find_child(monetary, "LineTotalAmount"))),
        "allowance_total": _parse_decimal(_text(_find_child(monetary, "AllowanceTotalAmount"))),
        "charge_total": _parse_decimal(_text(_find_child(monetary, "ChargeTotalAmount"))),
        "tax_exclusive_total": _parse_decimal(_text(_find_child(monetary, "TaxBasisTotalAmount"))),
        "tax_total": _parse_decimal(_text(_find_child(monetary, "TaxTotalAmount"))),
        "tax_inclusive_total": _parse_decimal(_text(_find_child(monetary, "GrandTotalAmount"))),
        "prepaid_amount": _parse_decimal(_text(_find_child(monetary, "TotalPrepaidAmount"))),
        "payable_rounding": _parse_decimal(_text(_find_child(monetary, "RoundingAmount"))),
        "payable_amount": _parse_decimal(_text(_find_child(monetary, "DuePayableAmount"))),
    }


def validate_xml_bytes(
    xml_bytes: bytes,
    *,
    file_label: str = "invoice.xml",
    profile: str = "auto",
) -> dict[str, Any]:
    findings: list[Finding] = []

    if DTD_OR_ENTITY_RE.search(xml_bytes):
        findings.append(
            Finding(
                rule_id="XML-XXE-GUARD",
                severity="ERROR",
                bt="XML",
                title="Forbidden DTD/ENTITY declaration detected",
                message="XML contains a DOCTYPE or ENTITY declaration which is forbidden in EN 16931 / XRechnung.",
                remediation="Remove all <!DOCTYPE ...> and <!ENTITY ...> declarations from the invoice XML.",
            )
        )
        return _build_result(file_label, "UNKNOWN", profile, {}, findings)

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        findings.append(
            Finding(
                rule_id="XML-WELLFORMED",
                severity="ERROR",
                bt="XML",
                title="Malformed XML syntax",
                message=f"XML parser error: {exc}",
                remediation="Fix XML well-formedness (closing tags, escaping &, UTF-8 encoding) before submission.",
            )
        )
        return _build_result(file_label, "UNKNOWN", profile, {}, findings)

    root_local = _local_name(root.tag)
    if root_local in ("Invoice", "CreditNote"):
        data = _extract_ubl(root)
    elif root_local == "CrossIndustryInvoice":
        data = _extract_cii(root)
    else:
        findings.append(
            Finding(
                rule_id="EN16931-SYNTAX",
                severity="ERROR",
                bt="ROOT",
                title="Unsupported root element",
                message=f"Root element <{root_local}> is neither UBL 2.1 (Invoice/CreditNote) nor UN/CEFACT CII (CrossIndustryInvoice).",
                remediation="Export the e-invoice as UBL 2.1 Invoice/CreditNote or UN/CEFACT CII CrossIndustryInvoice.",
            )
        )
        return _build_result(file_label, root_local, profile, {}, findings)

    spec_id = data["customization_id"]
    detected_xr = "xrechnung" in spec_id.lower()
    is_xrechnung = profile == "xrechnung-3.0" or (profile == "auto" and detected_xr)
    effective_profile = "xrechnung-3.0" if is_xrechnung else "en16931"

    # --- Core EN 16931 Header Rules ---
    if not spec_id:
        findings.append(
            Finding(
                "BR-01",
                "ERROR",
                "BT-24",
                "Missing CustomizationID (BT-24)",
                "Specification identifier (BT-24) is mandatory.",
                f"Set BT-24 to '{XRECHNUNG_3_0_SPEC_ID}' (for XRechnung 3.0) or the EN 16931 URN.",
                expected=XRECHNUNG_3_0_SPEC_ID,
            )
        )
    elif is_xrechnung and not spec_id.startswith(XRECHNUNG_3_0_SPEC_ID):
        findings.append(
            Finding(
                "BR-DE-21",
                "ERROR" if profile == "xrechnung-3.0" else "WARNING",
                "BT-24",
                "Non-XRechnung-3.0 CustomizationID",
                f"CustomizationID '{spec_id}' does not match XRechnung 3.0.x.",
                f"Update BT-24 to '{XRECHNUNG_3_0_SPEC_ID}'.",
                expected=XRECHNUNG_3_0_SPEC_ID,
                actual=spec_id,
            )
        )

    if not data["invoice_number"]:
        findings.append(
            Finding("BR-02", "ERROR", "BT-1", "Missing invoice number", "Invoice number (BT-1) must not be empty.", "Populate <cbc:ID> / <ram:ID> with a unique invoice number.")
        )

    if not data["issue_date"] or not _valid_iso_date(data["issue_date"]):
        findings.append(
            Finding(
                "BR-03",
                "ERROR",
                "BT-2",
                "Missing or invalid issue date",
                f"Invoice issue date (BT-2) '{data['issue_date']}' is missing or not a valid YYYY-MM-DD / YYYYMMDD date.",
                "Provide a valid calendar date in ISO format (e.g. 2027-01-15 or 20270115).",
                expected="YYYY-MM-DD",
                actual=data["issue_date"],
            )
        )

    if not data["type_code"]:
        findings.append(
            Finding("BR-04", "ERROR", "BT-3", "Missing invoice type code", "Invoice type code (BT-3) is required.", "Set BT-3 to '380' (Commercial Invoice) or '381' (Credit Note).", expected="380")
        )
    elif is_xrechnung and data["type_code"] not in ALLOWED_XRECHNUNG_TYPE_CODES:
        findings.append(
            Finding(
                "BR-DE-17",
                "ERROR",
                "BT-3",
                "Disallowed TypeCode for XRechnung 3.0",
                f"TypeCode '{data['type_code']}' is not permitted in XRechnung 3.0.",
                "Use an allowed UNTDID 1001 code: 326, 380, 381, 384, 389, 875, 876, or 877.",
                expected="380",
                actual=data["type_code"],
            )
        )

    if not ISO_4217_RE.match(data["currency"]):
        findings.append(
            Finding(
                "BR-05",
                "ERROR",
                "BT-5",
                "Invalid or missing currency code",
                f"DocumentCurrencyCode (BT-5) '{data['currency']}' is not a valid 3-letter ISO 4217 code.",
                "Set BT-5 to a valid ISO 4217 currency code such as 'EUR'.",
                expected="EUR",
                actual=data["currency"],
            )
        )

    # --- Seller & Buyer Party Rules ---
    if not data["seller_name"]:
        findings.append(Finding("BR-06", "ERROR", "BT-27", "Missing seller name", "Seller name (BT-27) is mandatory.", "Populate seller RegistrationName / Name."))
    if not data["buyer_name"]:
        findings.append(Finding("BR-07", "ERROR", "BT-44", "Missing buyer name", "Buyer name (BT-44) is mandatory.", "Populate buyer RegistrationName / Name."))
    if not ISO_COUNTRY_RE.match(data["seller_country"]):
        findings.append(Finding("BR-09", "ERROR", "BT-40", "Invalid seller country code", f"Seller country '{data['seller_country']}' must be ISO 3166-1 alpha-2.", "Set seller country code (e.g. 'DE').", expected="DE", actual=data["seller_country"]))
    if not ISO_COUNTRY_RE.match(data["buyer_country"]):
        findings.append(Finding("BR-11", "ERROR", "BT-55", "Invalid buyer country code", f"Buyer country '{data['buyer_country']}' must be ISO 3166-1 alpha-2.", "Set buyer country code (e.g. 'DE').", expected="DE", actual=data["buyer_country"]))

    if not data["seller_vat_id"] and not data["seller_tax_id"]:
        findings.append(
            Finding(
                "BR-S-02",
                "ERROR",
                "BT-31 / BT-32",
                "Missing seller VAT ID or tax registration",
                "Seller must provide either VAT identifier (BT-31) or tax registration identifier (BT-32).",
                "Add Seller VAT ID (schemeID='VA' / TaxScheme='VAT') or Tax ID.",
            )
        )

    # --- German XRechnung BR-DE Rules ---
    if is_xrechnung:
        if not data["buyer_reference"]:
            findings.append(
                Finding(
                    "BR-DE-15",
                    "ERROR",
                    "BT-10",
                    "Missing BuyerReference / Leitweg-ID (BT-10)",
                    "XRechnung strictly requires BuyerReference (BT-10) — e.g. Leitweg-ID for public authorities or cost center/order ref for B2B.",
                    "Populate <cbc:BuyerReference> / <ram:BuyerReference> (e.g. Leitweg-ID 991-12345-67 or B2B reference).",
                )
            )
        else:
            looks_lw, lw_valid, exp_chk, prov_chk = validate_leitweg_id(data["buyer_reference"])
            if looks_lw and not lw_valid:
                findings.append(
                    Finding(
                        "BR-DE-15-CHECKSUM",
                        "ERROR",
                        "BT-10",
                        "Invalid Leitweg-ID ISO 7064 Mod 97-10 check digit",
                        f"Leitweg-ID '{data['buyer_reference']}' has check digit '{prov_chk}', expected '{exp_chk}'.",
                        f"Correct the trailing 2 check digits of BT-10 to '{exp_chk}'.",
                        expected=exp_chk,
                        actual=prov_chk,
                    )
                )

        if not data["has_payment_means"] or not data["payment_means_code"]:
            findings.append(
                Finding(
                    "BR-DE-1",
                    "ERROR",
                    "BG-16 / BT-81",
                    "Missing payment instructions (BG-16 / BT-81)",
                    "XRechnung requires payment instructions with a valid UNCL 4461 payment means code (BT-81).",
                    "Add PaymentMeans / SpecifiedTradeSettlementPaymentMeans with code 58 (SEPA Credit Transfer).",
                    expected="58",
                )
            )
        elif data["payment_means_code"] in SEPA_PAYMENT_CODES:
            if not data["payee_iban"]:
                findings.append(
                    Finding(
                        "BR-DE-23-a",
                        "ERROR",
                        "BT-84",
                        "Missing IBAN for SEPA credit transfer",
                        f"PaymentMeansCode '{data['payment_means_code']}' requires a payee IBAN (BT-84).",
                        "Provide PayeeFinancialAccount/ID (UBL) or PayeePartyCreditorFinancialAccount/IBANID (CII).",
                    )
                )
            elif not validate_iban(data["payee_iban"]):
                findings.append(
                    Finding(
                        "BR-DE-23-IBAN",
                        "ERROR",
                        "BT-84",
                        "Invalid payee IBAN checksum",
                        f"Payee IBAN '{data['payee_iban']}' failed ISO 13616 Mod-97 checksum validation.",
                        "Verify and correct the IBAN digits in BT-84.",
                        actual=data["payee_iban"],
                    )
                )

        if not data["has_seller_contact"]:
            findings.append(
                Finding(
                    "BR-DE-2",
                    "ERROR",
                    "BG-6",
                    "Missing Seller Contact group (BG-6)",
                    "XRechnung mandates seller contact details (name, phone, email).",
                    "Add <cac:Contact> (UBL) or <ram:DefinedTradeContact> (CII) with Name, Telephone, and Email.",
                )
            )
        else:
            if not data["seller_contact_name"]:
                findings.append(Finding("BR-DE-5", "ERROR", "BT-41", "Missing seller contact name", "Seller contact point (BT-41) is mandatory in XRechnung.", "Set seller contact name or department."))
            phone_digits = re.sub(r"\D+", "", data["seller_contact_phone"])
            if len(phone_digits) < 3:
                findings.append(Finding("BR-DE-6", "ERROR", "BT-42", "Missing or invalid seller contact phone", "Seller contact telephone (BT-42) must contain at least 3 digits.", "Provide a valid telephone number (e.g. +49 30 1234567).", actual=data["seller_contact_phone"]))
            if not EMAIL_RE.match(data["seller_contact_email"]):
                findings.append(Finding("BR-DE-7", "ERROR", "BT-43", "Missing or invalid seller contact email", "Seller contact email (BT-43) must be a valid email address.", "Provide a valid billing email address (e.g. billing@example.de).", actual=data["seller_contact_email"]))

        if not data["seller_city"]:
            findings.append(Finding("BR-DE-3", "ERROR", "BT-37", "Missing seller city", "Seller postal address city (BT-37) is required in XRechnung.", "Populate seller CityName."))
        if not data["seller_postcode"]:
            findings.append(Finding("BR-DE-4", "ERROR", "BT-38", "Missing seller postal code", "Seller postal code (BT-38) is required in XRechnung.", "Populate seller PostalZone / PostcodeCode."))
        if not data["buyer_city"]:
            findings.append(Finding("BR-DE-8", "ERROR", "BT-52", "Missing buyer city", "Buyer postal address city (BT-52) is required in XRechnung.", "Populate buyer CityName."))
        if not data["buyer_postcode"]:
            findings.append(Finding("BR-DE-9", "ERROR", "BT-53", "Missing buyer postal code", "Buyer postal code (BT-53) is required in XRechnung.", "Populate buyer PostalZone / PostcodeCode."))

    # --- Lines & Exact Decimal Arithmetic Rules (BR-16, BR-CO-10..16, BR-S-08/09) ---
    if data["line_count"] <= 0:
        findings.append(Finding("BR-16", "ERROR", "BG-25", "No invoice lines found", "An EN 16931 invoice must contain at least one invoice line (BG-25).", "Add at least one InvoiceLine / IncludedSupplyChainTradeLineItem."))

    computed_line_sum = sum(data["line_amounts"], Decimal("0")).quantize(CENT, rounding=ROUND_HALF_UP)
    line_ext = data["line_extension_total"]
    allow_tot = data["allowance_total"]
    charge_tot = data["charge_total"]
    tax_excl = data["tax_exclusive_total"]
    tax_tot = data["tax_total"]
    tax_incl = data["tax_inclusive_total"]
    prepaid = data["prepaid_amount"] or Decimal("0")
    rounding = data["payable_rounding"] or Decimal("0")
    payable = data["payable_amount"]

    if line_ext is None:
        findings.append(Finding("BR-12", "ERROR", "BT-106", "Missing sum of invoice line net amounts", "BT-106 (LineExtensionAmount / LineTotalAmount) is mandatory.", f"Set BT-106 to {_fmt_money(computed_line_sum)}.", expected=_fmt_money(computed_line_sum)))
    elif data["line_amounts"] and line_ext.quantize(CENT, rounding=ROUND_HALF_UP) != computed_line_sum:
        findings.append(
            Finding(
                "BR-CO-10",
                "ERROR",
                "BT-106",
                "Invoice line net sum mismatch",
                f"Reported BT-106 ({_fmt_money(line_ext)}) != sum of line net amounts ({_fmt_money(computed_line_sum)}).",
                f"Set BT-106 to exact sum {_fmt_money(computed_line_sum)}.",
                expected=_fmt_money(computed_line_sum),
                actual=_fmt_money(line_ext),
            )
        )

    if allow_tot is not None and allow_tot.quantize(CENT, rounding=ROUND_HALF_UP) != data["computed_doc_allowances"].quantize(CENT, rounding=ROUND_HALF_UP):
        findings.append(
            Finding(
                "BR-CO-11",
                "ERROR",
                "BT-107",
                "Document allowances sum mismatch",
                f"BT-107 ({_fmt_money(allow_tot)}) != sum of document allowances ({_fmt_money(data['computed_doc_allowances'])}).",
                f"Set BT-107 to {_fmt_money(data['computed_doc_allowances'])}.",
                expected=_fmt_money(data["computed_doc_allowances"]),
                actual=_fmt_money(allow_tot),
            )
        )

    if charge_tot is not None and charge_tot.quantize(CENT, rounding=ROUND_HALF_UP) != data["computed_doc_charges"].quantize(CENT, rounding=ROUND_HALF_UP):
        findings.append(
            Finding(
                "BR-CO-12",
                "ERROR",
                "BT-108",
                "Document charges sum mismatch",
                f"BT-108 ({_fmt_money(charge_tot)}) != sum of document charges ({_fmt_money(data['computed_doc_charges'])}).",
                f"Set BT-108 to {_fmt_money(data['computed_doc_charges'])}.",
                expected=_fmt_money(data["computed_doc_charges"]),
                actual=_fmt_money(charge_tot),
            )
        )

    if line_ext is not None:
        expected_tax_excl = (line_ext - (allow_tot or Decimal("0")) + (charge_tot or Decimal("0"))).quantize(CENT, rounding=ROUND_HALF_UP)
        if tax_excl is None:
            findings.append(Finding("BR-13", "ERROR", "BT-109", "Missing invoice total without VAT", "BT-109 (TaxExclusiveAmount / TaxBasisTotalAmount) is mandatory.", f"Set BT-109 to {_fmt_money(expected_tax_excl)}.", expected=_fmt_money(expected_tax_excl)))
        elif tax_excl.quantize(CENT, rounding=ROUND_HALF_UP) != expected_tax_excl:
            findings.append(
                Finding(
                    "BR-CO-13",
                    "ERROR",
                    "BT-109",
                    "Invoice net total mismatch",
                    f"BT-109 ({_fmt_money(tax_excl)}) != BT-106 - BT-107 + BT-108 ({_fmt_money(expected_tax_excl)}).",
                    f"Set BT-109 to {_fmt_money(expected_tax_excl)}.",
                    expected=_fmt_money(expected_tax_excl),
                    actual=_fmt_money(tax_excl),
                )
            )

    vat_breakdowns = data["vat_breakdowns"]
    if vat_breakdowns:
        taxable_sum = sum((v["taxable"] for v in vat_breakdowns if v["taxable"] is not None), Decimal("0")).quantize(CENT, rounding=ROUND_HALF_UP)
        vat_sum = sum((v["tax_amount"] for v in vat_breakdowns if v["tax_amount"] is not None), Decimal("0")).quantize(CENT, rounding=ROUND_HALF_UP)
        line_vat_items = data["line_vat_items"]
        doc_ac = data["doc_allowance_charges"]
        s_lines_complete = all(r is not None and amt is not None for c, r, amt in line_vat_items if c == "S")
        has_s_lines = any(c == "S" for c, _r, _amt in line_vat_items)
        s_ac_complete = all(r is not None and amt is not None for _chg, c, r, amt in doc_ac if c == "S")
        s_sub_by_rate: dict[Decimal, Decimal] = {}
        br_co17_fired = False
        br_s09_fired = False
        br_s08_fired = False

        for v in vat_breakdowns:
            st_cat = str(v["category"] or "").upper()
            st_rate = _norm_rate(v["rate"])
            if st_cat == "S" and st_rate is not None and v["taxable"] is not None:
                s_sub_by_rate[st_rate] = s_sub_by_rate.get(st_rate, Decimal("0")) + v["taxable"]
            if v["taxable"] is not None and v["rate"] is not None and v["tax_amount"] is not None:
                exp_hu, exp_he = _round2_modes(v["taxable"] * v["rate"] / Decimal("100"))
                act_q = v["tax_amount"].quantize(CENT, rounding=ROUND_HALF_UP)
                if act_q not in (exp_hu, exp_he):
                    if not br_co17_fired:
                        findings.append(
                            Finding(
                                "BR-CO-17",
                                "ERROR",
                                "BT-117",
                                "VAT breakdown tax amount mismatch",
                                f"Category '{st_cat}' BT-117 ({_fmt_money(v['tax_amount'])}) != {_fmt_money(v['taxable'])} * {v['rate']}% ({_fmt_money(exp_hu)}).",
                                f"Set BT-117 for category '{st_cat}' to {_fmt_money(exp_hu)}.",
                                expected=_fmt_money(exp_hu),
                                actual=_fmt_money(v["tax_amount"]),
                            )
                        )
                        br_co17_fired = True
                    if st_cat == "S" and not br_s09_fired:
                        findings.append(
                            Finding(
                                "BR-S-09",
                                "ERROR",
                                "BT-117",
                                "VAT category tax amount arithmetic error",
                                f"Category 'S' tax {_fmt_money(v['tax_amount'])} != {_fmt_money(v['taxable'])} * {v['rate']}% ({_fmt_money(exp_hu)}).",
                                f"Set BT-117 for category 'S' to {_fmt_money(exp_hu)}.",
                                expected=_fmt_money(exp_hu),
                                actual=_fmt_money(v["tax_amount"]),
                            )
                        )
                        br_s09_fired = True

        if s_sub_by_rate and has_s_lines and s_lines_complete and s_ac_complete:
            for rate_q, actual_basis in s_sub_by_rate.items():
                expected_basis = sum(
                    (amt for c, r, amt in line_vat_items if c == "S" and r == rate_q and amt is not None),
                    Decimal("0"),
                )
                expected_basis += sum(
                    (amt for is_chg, c, r, amt in doc_ac if is_chg and c == "S" and r == rate_q and amt is not None),
                    Decimal("0"),
                )
                expected_basis -= sum(
                    (amt for is_chg, c, r, amt in doc_ac if (not is_chg) and c == "S" and r == rate_q and amt is not None),
                    Decimal("0"),
                )
                exp_hu, exp_he = _round2_modes(expected_basis)
                act_q = actual_basis.quantize(CENT, rounding=ROUND_HALF_UP)
                if act_q not in (exp_hu, exp_he):
                    findings.append(
                        Finding(
                            "BR-S-08",
                            "ERROR",
                            "BT-116",
                            "VAT category 'S' taxable base mismatch",
                            f"Category 'S' BT-116 ({_fmt_money(actual_basis)}) != sum(BT-131) + BG-21 - BG-20 ({_fmt_money(exp_hu)}).",
                            "Include all category 'S' BG-20 document allowances (subtract) and BG-21 charges (add) in BT-116.",
                            expected=_fmt_money(exp_hu),
                            actual=_fmt_money(actual_basis),
                        )
                    )
                    br_s08_fired = True
                    break
        elif not br_s08_fired and tax_excl is not None and taxable_sum != tax_excl.quantize(CENT, rounding=ROUND_HALF_UP):
            findings.append(
                Finding(
                    "BR-S-08",
                    "ERROR",
                    "BT-116 / BT-109",
                    "VAT breakdown taxable bases do not match net total",
                    f"Sum of BG-23 taxable amounts ({_fmt_money(taxable_sum)}) != BT-109 ({_fmt_money(tax_excl)}).",
                    "Reconcile VAT category taxable bases (BT-116) against BT-109.",
                    expected=_fmt_money(tax_excl),
                    actual=_fmt_money(taxable_sum),
                )
            )
        if tax_tot is not None and vat_sum != tax_tot.quantize(CENT, rounding=ROUND_HALF_UP):
            findings.append(
                Finding(
                    "BR-CO-14",
                    "ERROR",
                    "BT-110",
                    "Invoice total VAT does not match VAT breakdown sum",
                    f"BT-110 ({_fmt_money(tax_tot)}) != sum of BG-23 tax amounts ({_fmt_money(vat_sum)}).",
                    f"Set BT-110 to {_fmt_money(vat_sum)}.",
                    expected=_fmt_money(vat_sum),
                    actual=_fmt_money(tax_tot),
                )
            )

    if tax_excl is not None:
        expected_gross = (tax_excl + (tax_tot or Decimal("0"))).quantize(CENT, rounding=ROUND_HALF_UP)
        if tax_incl is None:
            findings.append(Finding("BR-14", "ERROR", "BT-112", "Missing invoice total with VAT", "BT-112 (TaxInclusiveAmount / GrandTotalAmount) is mandatory.", f"Set BT-112 to {_fmt_money(expected_gross)}.", expected=_fmt_money(expected_gross)))
        elif tax_incl.quantize(CENT, rounding=ROUND_HALF_UP) != expected_gross:
            findings.append(
                Finding(
                    "BR-CO-15",
                    "ERROR",
                    "BT-112",
                    "Invoice gross total mismatch",
                    f"BT-112 ({_fmt_money(tax_incl)}) != BT-109 ({_fmt_money(tax_excl)}) + BT-110 ({_fmt_money(tax_tot or Decimal('0'))}) = {_fmt_money(expected_gross)}.",
                    f"Set BT-112 to exact gross total {_fmt_money(expected_gross)}.",
                    expected=_fmt_money(expected_gross),
                    actual=_fmt_money(tax_incl),
                )
            )

    if tax_incl is not None:
        expected_payable = (tax_incl - prepaid + rounding).quantize(CENT, rounding=ROUND_HALF_UP)
        if payable is None:
            findings.append(Finding("BR-15", "ERROR", "BT-115", "Missing amount due for payment", "BT-115 (PayableAmount / DuePayableAmount) is mandatory.", f"Set BT-115 to {_fmt_money(expected_payable)}.", expected=_fmt_money(expected_payable)))
        elif payable.quantize(CENT, rounding=ROUND_HALF_UP) != expected_payable:
            findings.append(
                Finding(
                    "BR-CO-16",
                    "ERROR",
                    "BT-115",
                    "Amount due for payment mismatch",
                    f"BT-115 ({_fmt_money(payable)}) != BT-112 - BT-113 + BT-114 ({_fmt_money(expected_payable)}).",
                    f"Set BT-115 to {_fmt_money(expected_payable)}.",
                    expected=_fmt_money(expected_payable),
                    actual=_fmt_money(payable),
                )
            )

    # Fail-closed KoSIT v1.6.3 XPTY0004 silent-crash guard (itplr-kosit/validator#214)
    findings.extend(_scan_xpty0004_silent_crash(root, root_local))

    totals_summary = {
        "line_extension_reported": _fmt_money(line_ext),
        "line_extension_computed": _fmt_money(computed_line_sum),
        "tax_exclusive_reported": _fmt_money(tax_excl),
        "tax_total_reported": _fmt_money(tax_tot),
        "tax_inclusive_reported": _fmt_money(tax_incl),
        "payable_reported": _fmt_money(payable),
        "currency": data["currency"],
    }
    return _build_result(file_label, data["syntax"], effective_profile, totals_summary, findings)


def _build_result(
    file_label: str,
    syntax: str,
    profile: str,
    totals: dict[str, Any],
    findings: list[Finding],
) -> dict[str, Any]:
    errors = [f for f in findings if f.severity == "ERROR"]
    warnings = [f for f in findings if f.severity == "WARNING"]
    enriched_findings: list[dict[str, Any]] = []
    for f in findings:
        row = asdict(f)
        row["doc_url"] = resolve_rule_doc_url(f.rule_id, f"{f.bt} {f.title} {f.message}")
        enriched_findings.append(row)
    valid = len(errors) == 0
    out: dict[str, Any] = {
        "file": file_label,
        "syntax": syntax,
        "profile": profile,
        "valid": valid,
        "errorCount": len(errors),
        "warningCount": len(warnings),
        "totals": totals,
        "findings": enriched_findings,
        "ruleDocsUrl": RULE_DOCS_URL,
        "benchmarkStudyUrl": BENCHMARK_STUDY_URL,
    }
    if not valid:
        out["kositReportUrl"] = KOSIT_REPORT_URL
        out["fixPackUrl"] = FIX_PACK_URL
    if _hints_enabled():
        out["_meta"] = build_hosted_meta("local-preflight-zero-egress")
    return out


def validate_file(path: Path, *, profile: str = "auto") -> dict[str, Any]:
    raw = path.read_bytes()
    label = str(path)
    if path.suffix.lower() == ".pdf" or raw.startswith(b"%PDF-"):
        extracted = extract_xml_from_pdf(raw)
        if not extracted:
            return _build_result(
                label,
                "PDF (no embedded EN 16931 XML)",
                profile,
                {},
                [
                    Finding(
                        rule_id="ZUGFERD-XML-MISSING",
                        severity="ERROR",
                        bt="PDF/A-3",
                        title="No embedded ZUGFeRD / Factur-X XML found in PDF",
                        message="PDF file does not contain an extractable CrossIndustryInvoice or UBL XML stream.",
                        remediation="Embed a compliant factur-x.xml / zugferd-invoice.xml attachment inside the PDF/A-3 container.",
                    )
                ],
            )
        res = validate_xml_bytes(extracted, file_label=label, profile=profile)
        res["syntax"] = f"ZUGFeRD/Factur-X PDF ({res['syntax']})"
        return res
    return validate_xml_bytes(raw, file_label=label, profile=profile)


def validate_directory(root_dir: Path, *, profile: str = "auto") -> dict[str, Any]:
    """Recursively validate all .xml and .pdf e-invoices under a directory (zero-egress, symlink-safe)."""
    root_real = Path(os.path.realpath(str(root_dir)))
    if not root_real.is_dir():
        raise FileNotFoundError(f"Directory not found: {root_dir}")
    files: list[Path] = []
    skipped: list[dict[str, str]] = []

    def walk(cur: Path, rel_prefix: str, depth: int) -> None:
        if depth > 64:
            return
        try:
            entries = sorted(os.scandir(cur), key=lambda e: e.name)
        except OSError:
            return
        for ent in entries:
            rel = f"{rel_prefix}/{ent.name}" if rel_prefix else ent.name
            if ent.is_symlink():
                skipped.append({"relPath": rel, "reason": "symlink_skipped"})
                continue
            if ent.is_dir(follow_symlinks=False):
                if ent.name.startswith(".") or ent.name in ("node_modules", "__pycache__", ".venv", "venv"):
                    continue
                walk(Path(ent.path), rel, depth + 1)
            elif ent.is_file(follow_symlinks=False):
                if ent.name.lower().endswith((".xml", ".pdf")):
                    files.append(Path(ent.path))

    walk(root_real, "", 0)
    results = [validate_file(p, profile=profile) for p in files]
    total_errors = sum(int(r["errorCount"]) for r in results)
    total_warnings = sum(int(r["warningCount"]) for r in results)
    valid = len(results) > 0 and total_errors == 0
    out: dict[str, Any] = {
        "directory": str(root_dir),
        "profile": profile,
        "zeroEgress": True,
        "valid": valid,
        "filesChecked": len(results),
        "errorCount": total_errors,
        "warningCount": total_warnings,
        "skipped": skipped,
        "results": results,
        "ruleDocsUrl": RULE_DOCS_URL,
        "benchmarkStudyUrl": BENCHMARK_STUDY_URL,
    }
    if not valid:
        out["kositReportUrl"] = KOSIT_REPORT_URL
        out["fixPackUrl"] = FIX_PACK_URL
    if _hints_enabled():
        out["_meta"] = build_hosted_meta("local-preflight-zero-egress")
    return out


def discover_files(patterns_raw: str) -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    tokens = [tok.strip() for tok in re.split(r"[\n,]+", patterns_raw) if tok.strip()]
    for pattern in tokens:
        matches = sorted(glob.glob(pattern, recursive=True))
        for m in matches:
            p = Path(m)
            if p.is_file():
                resolved = p.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    out.append(p)
    return out


def build_sarif(file_results: list[dict[str, Any]]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []
    for res in file_results:
        for f in res["findings"]:
            rid = f["rule_id"]
            doc_url = f.get("doc_url") or resolve_rule_doc_url(rid, f"{f.get('bt', '')} {f.get('title', '')}")
            if rid not in rules_map:
                rules_map[rid] = {
                    "id": rid,
                    "shortDescription": {"text": f"{rid} ({f['bt']}): {f['title']}"},
                    "helpUri": doc_url,
                    "help": {"text": f"{f['remediation']} Docs: {doc_url}"},
                }
            sarif_results.append(
                {
                    "ruleId": rid,
                    "level": "error" if f["severity"] == "ERROR" else "warning",
                    "message": {"text": f"{f['message']} Remediation: {f['remediation']} Docs: {doc_url}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": res["file"].replace("\\", "/")}
                            }
                        }
                    ],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Liebreich XRechnung & EN 16931 Validator",
                        "informationUri": VALIDATOR_URL,
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def _escape_gha(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def emit_github_annotations(file_results: list[dict[str, Any]]) -> None:
    for res in file_results:
        file_uri = res["file"].replace("\\", "/")
        for f in res["findings"]:
            cmd = "error" if f["severity"] == "ERROR" else "warning"
            title = _escape_gha(f"{f['rule_id']} ({f['bt']})")
            doc_url = f.get("doc_url") or resolve_rule_doc_url(f["rule_id"], f"{f.get('bt', '')} {f.get('title', '')}")
            msg = _escape_gha(f"{f['message']} Fix: {f['remediation']} Docs: {doc_url}")
            print(f"::{cmd} file={file_uri},title={title}::{msg}")


def render_step_summary(file_results: list[dict[str, Any]], total_errors: int, total_warnings: int) -> str:
    status_badge = "PASS" if total_errors == 0 else "FAIL"
    lines = [
        f"## XRechnung & EN 16931 E-Invoice Gate — {status_badge}",
        "",
        f"- **Files checked:** `{len(file_results)}` (Zero-Egress local validation)",
        f"- **Errors:** `{total_errors}` · **Warnings:** `{total_warnings}`",
        "",
        "| File | Syntax | Profile | Errors | Warnings | Status |",
        "|---|---|---|---:|---:|---|",
    ]
    for res in file_results:
        st = "PASS" if res["valid"] else "FAIL"
        lines.append(
            f"| `{res['file']}` | {res['syntax']} | `{res['profile']}` | {res['errorCount']} | {res['warningCount']} | **{st}** |"
        )
    if total_errors > 0:
        lines.extend(
            [
                "",
                "### Findings",
                "",
                "| File | Rule | BT | Finding | Fix |",
                "|---|---|---|---|---|",
            ]
        )
        first_err_code = ""
        for res in file_results:
            for f in res["findings"]:
                doc_url = f.get("doc_url") or resolve_rule_doc_url(f["rule_id"], f"{f.get('bt', '')} {f.get('title', '')}")
                if not first_err_code and f.get("severity") == "ERROR" and f.get("rule_id"):
                    first_err_code = str(f["rule_id"]).strip()
                lines.append(
                    f"| `{res['file']}` | [`{f['rule_id']}`]({doc_url}) | `{f['bt']}` | {f['message']} | {f['remediation']} |"
                )
        if first_err_code:
            from urllib.parse import quote
            diag_url = f"{VALIDATOR_URL}?code={quote(first_err_code, safe='')}#diagnose-ohne-rechnung"
        else:
            diag_url = DIAGNOSE_URL
        lines.extend(
            [
                "",
                "---",
                "**Need visual XML/PDF inspection or a 48h root-cause fix before the `01.01.2027` German B2B E-Rechnung deadline?**",
                f"- Free Zero-Egress Browser Validator & KoSIT Validator Report (XRechnung 3.0.2, **19 € Endpreis gemäß § 19 UStG**): {KOSIT_REPORT_URL}",
                f"- 19 € Single-Error Diagnosis without invoice upload (**19 € Endpreis gemäß § 19 UStG**): {diag_url}",
                f"- 48h Sample Invoice Diagnosis & Fix Pack (**390 € Endpreis gemäß § 19 UStG** / **€390 final, § 19 UStG**): {FIX_PACK_URL}",
                f"- Error Code Guide (BR-DE-15, BR-CO-10, BR-DE-1, BR-DE-2, ZUGFeRD PDF/A-3): {RULE_DOCS_URL}",
            ]
        )
    return "\n".join(lines) + "\n"


def _write_github_output(outputs: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT", "").strip()
    if not out_path:
        return
    with Path(out_path).open("a", encoding="utf-8") as fh:
        for k, v in outputs.items():
            fh.write(f"{k}={v}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-egress EN 16931 / XRechnung 3.0.2 / ZUGFeRD CI validator")
    parser.add_argument("--files", default=os.environ.get("INPUT_FILES", "**/*.xml"))
    parser.add_argument("--profile", default=os.environ.get("INPUT_PROFILE", "auto"), choices=["auto", "xrechnung-3.0", "en16931"])
    parser.add_argument("--fail-on-error", default=os.environ.get("INPUT_FAIL_ON_ERROR", "true"))
    parser.add_argument("--fail-on-warning", default=os.environ.get("INPUT_FAIL_ON_WARNING", "false"))
    parser.add_argument("--sarif-path", default=os.environ.get("INPUT_SARIF_PATH", "xrechnung-en16931-report.sarif"))
    parser.add_argument("--report-path", default=os.environ.get("INPUT_REPORT_PATH", "xrechnung-en16931-report.json"))
    args = parser.parse_args(argv)

    fail_on_error = str(args.fail_on_error).strip().lower() in ("1", "true", "yes")
    fail_on_warning = str(args.fail_on_warning).strip().lower() in ("1", "true", "yes")

    files = discover_files(args.files)
    if not files:
        print(f"::error::No invoice files matched pattern: {args.files}")
        _write_github_output({"valid": "false", "files_checked": "0", "error_count": "1", "warning_count": "0", "report_path": "", "sarif_path": ""})
        return 1 if fail_on_error else 0

    file_results = [validate_file(p, profile=args.profile) for p in files]
    total_errors = sum(r["errorCount"] for r in file_results)
    total_warnings = sum(r["warningCount"] for r in file_results)
    all_valid = total_errors == 0 and (not fail_on_warning or total_warnings == 0)

    emit_github_annotations(file_results)

    report_written = ""
    if str(args.report_path).strip():
        rp = Path(args.report_path)
        rp.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "validator": "liebreich-xrechnung-en16931-action/1.0",
            "profile": args.profile,
            "zeroEgress": True,
            "valid": all_valid,
            "filesChecked": len(file_results),
            "errorCount": total_errors,
            "warningCount": total_warnings,
            "results": file_results,
        }
        rp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        report_written = str(rp)

    sarif_written = ""
    if str(args.sarif_path).strip():
        sp = Path(args.sarif_path)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(json.dumps(build_sarif(file_results), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        sarif_written = str(sp)

    summary_md = render_step_summary(file_results, total_errors, total_warnings)
    summary_env = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_env:
        with Path(summary_env).open("a", encoding="utf-8") as fh:
            fh.write(summary_md)

    _write_github_output(
        {
            "valid": "true" if all_valid else "false",
            "files_checked": str(len(file_results)),
            "error_count": str(total_errors),
            "warning_count": str(total_warnings),
            "report_path": report_written,
            "sarif_path": sarif_written,
        }
    )

    print(
        f"XRechnung/EN16931 Gate: files={len(file_results)} errors={total_errors} warnings={total_warnings} status={'PASS' if all_valid else 'FAIL'}"
    )
    if (fail_on_error and total_errors > 0) or (fail_on_warning and total_warnings > 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
