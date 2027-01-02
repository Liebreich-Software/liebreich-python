"""Tests for 100% zero-egress local XRechnung 3.0.2 / ZUGFeRD 2.3 validator in liebreich."""

from __future__ import annotations

import json
from pathlib import Path
import zlib

import pytest

import liebreich
from liebreich import cli, resolve_rule_doc_url, validate_erechnung_local, validate_erechnung_xml_local

VALID_UBL = b"""<?xml version="1.0" encoding="UTF-8"?>
<ubl:Invoice xmlns:ubl="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
  xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
  xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0</cbc:CustomizationID>
  <cbc:ProfileID>urn:fdc:peppol.eu:2017:poacc:billing:01:1.0</cbc:ProfileID>
  <cbc:ID>RE-2027-001</cbc:ID>
  <cbc:IssueDate>2027-01-05</cbc:IssueDate>
  <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>
  <cbc:DocumentCurrencyCode>EUR</cbc:DocumentCurrencyCode>
  <cbc:BuyerReference>991-12345-73</cbc:BuyerReference>
  <cac:AccountingSupplierParty><cac:Party>
    <cac:PostalAddress><cbc:CityName>Berlin</cbc:CityName><cbc:PostalZone>10115</cbc:PostalZone><cac:Country><cbc:IdentificationCode>DE</cbc:IdentificationCode></cac:Country></cac:PostalAddress>
    <cac:PartyTaxScheme><cbc:CompanyID>DE123456789</cbc:CompanyID><cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:PartyTaxScheme>
    <cac:PartyLegalEntity><cbc:RegistrationName>Liebreich GmbH</cbc:RegistrationName></cac:PartyLegalEntity>
    <cac:Contact><cbc:Name>Max</cbc:Name><cbc:Telephone>+49 30 123456</cbc:Telephone><cbc:ElectronicMail>billing@example.de</cbc:ElectronicMail></cac:Contact>
  </cac:Party></cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty><cac:Party>
    <cac:PostalAddress><cbc:CityName>Hamburg</cbc:CityName><cbc:PostalZone>20095</cbc:PostalZone><cac:Country><cbc:IdentificationCode>DE</cbc:IdentificationCode></cac:Country></cac:PostalAddress>
    <cac:PartyLegalEntity><cbc:RegistrationName>Kunde AG</cbc:RegistrationName></cac:PartyLegalEntity>
  </cac:Party></cac:AccountingCustomerParty>
  <cac:PaymentMeans><cbc:PaymentMeansCode>58</cbc:PaymentMeansCode><cac:PayeeFinancialAccount><cbc:ID>DE89370400440532013000</cbc:ID></cac:PayeeFinancialAccount></cac:PaymentMeans>
  <cac:TaxTotal><cbc:TaxAmount currencyID="EUR">19.00</cbc:TaxAmount>
    <cac:TaxSubtotal><cbc:TaxableAmount currencyID="EUR">100.00</cbc:TaxableAmount><cbc:TaxAmount currencyID="EUR">19.00</cbc:TaxAmount>
      <cac:TaxCategory><cbc:ID>S</cbc:ID><cbc:Percent>19</cbc:Percent><cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:TaxCategory>
    </cac:TaxSubtotal>
  </cac:TaxTotal>
  <cac:LegalMonetaryTotal>
    <cbc:LineExtensionAmount currencyID="EUR">100.00</cbc:LineExtensionAmount>
    <cbc:TaxExclusiveAmount currencyID="EUR">100.00</cbc:TaxExclusiveAmount>
    <cbc:TaxInclusiveAmount currencyID="EUR">119.00</cbc:TaxInclusiveAmount>
    <cbc:PayableAmount currencyID="EUR">119.00</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
  <cac:InvoiceLine><cbc:ID>1</cbc:ID><cbc:InvoicedQuantity unitCode="C62">1</cbc:InvoicedQuantity>
    <cbc:LineExtensionAmount currencyID="EUR">100.00</cbc:LineExtensionAmount>
    <cac:Item><cbc:Name>Service</cbc:Name><cac:ClassifiedTaxCategory><cbc:ID>S</cbc:ID><cbc:Percent>19</cbc:Percent><cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:ClassifiedTaxCategory></cac:Item>
    <cac:Price><cbc:PriceAmount currencyID="EUR">100.00</cbc:PriceAmount></cac:Price>
  </cac:InvoiceLine>
</ubl:Invoice>
"""


def test_version_and_valid_ubl_local(tmp_path: Path) -> None:
    assert liebreich.__version__ == "1.3.3"
    p = tmp_path / "valid.xml"
    p.write_bytes(VALID_UBL)
    res = validate_erechnung_local(p, profile="xrechnung-3.0")
    assert res["valid"] is True
    assert res["errorCount"] == 0
    assert res["benchmarkStudyUrl"] == "https://liebreichsoftware.com/studien/kosit-xrechnung-2027-validator-benchmark/"
    assert res["_meta"]["engine"] == "local-preflight-zero-egress"
    assert "2,000 calls" in res["_meta"]["hostedCertification"]["noteEn"]
    assert "2.000 Calls" in res["_meta"]["hostedCertification"]["noteDe"]


def test_xrechnung_directory_sarif_and_dedicated_entrypoint(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    inv_dir = tmp_path / "invoices"
    inv_dir.mkdir()
    (inv_dir / "ok.xml").write_bytes(VALID_UBL)
    broken = VALID_UBL.replace(b"991-12345-73", b"991-12345-99")
    (inv_dir / "bad.xml").write_bytes(broken)

    # RED: directory with 1 invalid invoice must exit 1 and emit SARIF 2.1.0
    sarif_out = tmp_path / "out.sarif.json"
    rc_bad = cli.main_xrechnung([str(inv_dir), "--format", "sarif", "--out", str(sarif_out)])
    assert rc_bad == 1
    sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert any(r["ruleId"] == "BR-DE-15-CHECKSUM" for r in sarif_doc["runs"][0]["results"])
    capsys.readouterr()

    # GREEN: directory with only valid invoice exits 0
    (inv_dir / "bad.xml").unlink()
    rc_ok = cli.main_xrechnung([str(inv_dir), "--format", "json"])
    assert rc_ok == 0
    batch = json.loads(capsys.readouterr().out)
    assert batch["valid"] is True
    assert batch["filesChecked"] == 1
    assert batch["zeroEgress"] is True

    # Empty directory fails closed with exit 2
    empty = tmp_path / "empty_invoices"
    empty.mkdir()
    assert cli.main_xrechnung([str(empty)]) == 2
    capsys.readouterr()


def test_cheater_red_broken_and_xxe_and_zugferd_pdf(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    broken = VALID_UBL.replace(b"991-12345-73", b"991-12345-99").replace(b"119.00", b"125.00")
    bp = tmp_path / "broken.xml"
    bp.write_bytes(broken)
    rc = cli.main(["--json", "xrechnung-local", str(bp)])
    assert rc == 1
    out = capsys.readouterr()
    parsed = json.loads(out.out)
    assert parsed["valid"] is False
    assert parsed["zeroEgress"] is True
    rule_ids = {f["rule_id"] for f in parsed["findings"]}
    assert "BR-DE-15-CHECKSUM" in rule_ids
    assert "BR-CO-15" in rule_ids
    by_id = {f["rule_id"]: f for f in parsed["findings"]}
    assert by_id["BR-DE-15-CHECKSUM"]["doc_url"] == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/"
    assert by_id["BR-CO-15"]["doc_url"] == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-15/"
    assert parsed["kositReportUrl"] == "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#kosit-bridge-title"
    assert parsed["fixPackUrl"] == "https://liebreichsoftware.com/de/e-rechnung-48h-fix/"
    assert "xrechnung-zugferd-pruefen/?paket=erechnung-batch25-19#batch25-root" in out.err
    assert "#kosit-pro-panel" not in out.err
    assert "/de/e-rechnung-48h-fix/" in out.err
    assert "§ 19 UStG" in out.err
    assert "offizieller kosit" not in out.err.lower()
    assert "official kosit" not in out.err.lower()

    rc_text = cli.main(["xrechnung-local", str(bp)])
    assert rc_text == 1
    out_text = capsys.readouterr()
    assert "Docs: https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/" in out_text.out
    assert "Docs: https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-15/" in out_text.out

    xxe = validate_erechnung_xml_local(b"<!DOCTYPE x [<!ENTITY a SYSTEM 'file:///etc/passwd'>]><Invoice/>")
    assert xxe["valid"] is False
    assert xxe["findings"][0]["rule_id"] == "XML-XXE-GUARD"
    assert xxe["findings"][0]["doc_url"] == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/"

    pdf_p = tmp_path / "zugferd.pdf"
    pdf_p.write_bytes(b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + zlib.compress(VALID_UBL) + b"\nendstream\nendobj\n%%EOF\n")
    rc_pdf = cli.main(["--json", "xrechnung-local", str(pdf_p)])
    assert rc_pdf == 0
    out_pdf = capsys.readouterr()
    parsed_pdf = json.loads(out_pdf.out)
    assert parsed_pdf["valid"] is True
    assert parsed_pdf["_meta"]["hostedCertification"]["engine"].startswith("KoSIT v1.6.3")


def test_cheater_red_contextual_rule_doc_urls() -> None:
    assert resolve_rule_doc_url("BR-CO-10") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-10-summenfehler/"
    assert resolve_rule_doc_url("BR-CO-15") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-15/"
    assert resolve_rule_doc_url("BR-DE-21") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-21/"
    assert resolve_rule_doc_url("NO_SCENARIO_MATCHED") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-21/"
    assert resolve_rule_doc_url("PEPPOL-EN16931-R008") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/peppol-en16931-r008/"
    assert resolve_rule_doc_url("CUSTOM", "Empty element found") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/peppol-en16931-r008/"
    assert resolve_rule_doc_url("BR-CO-15") != resolve_rule_doc_url("BR-CO-10")
    assert resolve_rule_doc_url("BR-DE-1") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-1-zahlungsbedingungen/"
    assert resolve_rule_doc_url("BR-DE-23-a") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-1-zahlungsbedingungen/"
    assert resolve_rule_doc_url("BR-DE-2") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-2-verkaeufer-kontakt/"
    assert resolve_rule_doc_url("BR-DE-15") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-de-15-leitweg-id/"
    assert resolve_rule_doc_url("ZUGFERD-XML-MISSING") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/"
    assert resolve_rule_doc_url("PDF/A-3") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/zugferd-pdfa3-fehler/"
    assert resolve_rule_doc_url("DATEV") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/"
    assert resolve_rule_doc_url("CUSTOM", "Lexware export rejected") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/"
    assert resolve_rule_doc_url("CUSTOM", "sevDesk import error") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/datev-lexware-sevdesk-abgelehnt/"
    assert resolve_rule_doc_url("PFLICHT-2027") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/pflicht-2027-800000-euro-check/"
    assert resolve_rule_doc_url("BR-DE-17") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/"
    assert resolve_rule_doc_url("BR-DE-15") != resolve_rule_doc_url("BR-DE-1")
    assert resolve_rule_doc_url("BR-S-08") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-s-08/"
    assert resolve_rule_doc_url("BR-CO-17") == "https://liebreichsoftware.com/tools/de/xrechnung-fehler/br-co-17/"


def test_br_co_10_and_br_s_08_exact_parity() -> None:
    br_co_10_fail = (
        VALID_UBL
        .replace(b"<cbc:LineExtensionAmount currencyID=\"EUR\">100.00</cbc:LineExtensionAmount>", b"<cbc:LineExtensionAmount currencyID=\"EUR\">100.01</cbc:LineExtensionAmount>", 1)
        .replace(b"<cbc:TaxExclusiveAmount currencyID=\"EUR\">100.00</cbc:TaxExclusiveAmount>", b"<cbc:TaxExclusiveAmount currencyID=\"EUR\">100.01</cbc:TaxExclusiveAmount>")
        .replace(b"<cbc:TaxableAmount currencyID=\"EUR\">100.00</cbc:TaxableAmount>", b"<cbc:TaxableAmount currencyID=\"EUR\">100.01</cbc:TaxableAmount>")
        .replace(b"<cbc:TaxInclusiveAmount currencyID=\"EUR\">119.00</cbc:TaxInclusiveAmount>", b"<cbc:TaxInclusiveAmount currencyID=\"EUR\">119.01</cbc:TaxInclusiveAmount>")
        .replace(b"<cbc:PayableAmount currencyID=\"EUR\">119.00</cbc:PayableAmount>", b"<cbc:PayableAmount currencyID=\"EUR\">119.01</cbc:PayableAmount>")
    )
    res_co10 = validate_erechnung_xml_local(br_co_10_fail)
    ids_co10 = {f["rule_id"] for f in res_co10["findings"]}
    assert "BR-CO-10" in ids_co10
    assert "BR-S-08" in ids_co10

    br_s08_fail = (
        VALID_UBL
        .replace(
            b"<cac:TaxTotal>",
            b"<cac:AllowanceCharge><cbc:ChargeIndicator>false</cbc:ChargeIndicator><cbc:Amount currencyID=\"EUR\">5.00</cbc:Amount><cac:TaxCategory><cbc:ID>S</cbc:ID><cbc:Percent>19</cbc:Percent><cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:TaxCategory></cac:AllowanceCharge><cac:TaxTotal>",
        )
        .replace(b"<cbc:TaxExclusiveAmount currencyID=\"EUR\">100.00</cbc:TaxExclusiveAmount>", b"<cbc:TaxExclusiveAmount currencyID=\"EUR\">95.00</cbc:TaxExclusiveAmount>")
        .replace(b"<cbc:TaxInclusiveAmount currencyID=\"EUR\">119.00</cbc:TaxInclusiveAmount>", b"<cbc:TaxInclusiveAmount currencyID=\"EUR\">113.05</cbc:TaxInclusiveAmount>")
        .replace(b"<cbc:PayableAmount currencyID=\"EUR\">119.00</cbc:PayableAmount>", b"<cbc:PayableAmount currencyID=\"EUR\">113.05</cbc:PayableAmount>")
        .replace(b"<cbc:TaxAmount currencyID=\"EUR\">19.00</cbc:TaxAmount>", b"<cbc:TaxAmount currencyID=\"EUR\">18.05</cbc:TaxAmount>")
        .replace(b"<cbc:LineExtensionAmount currencyID=\"EUR\">100.00</cbc:LineExtensionAmount>\n    <cbc:TaxExclusiveAmount", b"<cbc:LineExtensionAmount currencyID=\"EUR\">100.00</cbc:LineExtensionAmount>\n    <cbc:AllowanceTotalAmount currencyID=\"EUR\">5.00</cbc:AllowanceTotalAmount>\n    <cbc:TaxExclusiveAmount")
    )
    res_s08 = validate_erechnung_xml_local(br_s08_fail)
    ids_s08 = {f["rule_id"] for f in res_s08["findings"]}
    assert "BR-S-08" in ids_s08
    assert "BR-CO-17" in ids_s08
    assert "BR-S-09" in ids_s08
