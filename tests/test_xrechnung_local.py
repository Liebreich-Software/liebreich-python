"""Tests for 100% zero-egress local XRechnung 3.0.2 / ZUGFeRD 2.3 validator in liebreich."""

from __future__ import annotations

import json
from pathlib import Path
import zlib

import pytest

import liebreich
from liebreich import cli, validate_erechnung_local, validate_erechnung_xml_local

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
    assert liebreich.__version__ == "1.1.1"
    p = tmp_path / "valid.xml"
    p.write_bytes(VALID_UBL)
    res = validate_erechnung_local(p, profile="xrechnung-3.0")
    assert res["valid"] is True
    assert res["errorCount"] == 0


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
    assert "erechnung-fix-390" in out.err
    assert "§ 19 UStG" in out.err

    xxe = validate_erechnung_xml_local(b"<!DOCTYPE x [<!ENTITY a SYSTEM 'file:///etc/passwd'>]><Invoice/>")
    assert xxe["valid"] is False
    assert xxe["findings"][0]["rule_id"] == "XML-XXE-GUARD"

    pdf_p = tmp_path / "zugferd.pdf"
    pdf_p.write_bytes(b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + zlib.compress(VALID_UBL) + b"\nendstream\nendobj\n%%EOF\n")
    rc_pdf = cli.main(["--json", "xrechnung-local", str(pdf_p)])
    assert rc_pdf == 0
    out_pdf = capsys.readouterr()
    assert json.loads(out_pdf.out)["valid"] is True
