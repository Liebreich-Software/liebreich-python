"""Cryptographic unit tests for Ed25519 Proof-Carrying Attestations (`liebreich-attestation-v1`)."""

from __future__ import annotations

import copy
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from liebreich import (
    LiebreichClient,
    canonical_payload_bytes,
    compute_payload_sha256,
    verify_attestation_offline,
)
from liebreich.attestation import b64url_encode, build_signing_input


def _make_signed_fixture() -> tuple[dict, dict]:
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kid = "lb-ed25519-testfixture001"
    jwks = {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": kid,
                "x": b64url_encode(pub_raw),
            }
        ]
    }
    doc = {
        "tool": "bfsg-check",
        "url": "https://liebreichsoftware.com",
        "accessibilityScore": 100.0,  # whole-number float must canonicalize identically to 100
        "grade": "A+",
        "findingCount": 0,
        "cached": False,
    }
    issued_at = "2026-11-29T12:00:00Z"
    digest = compute_payload_sha256(doc)
    sig = priv.sign(build_signing_input(kid, issued_at, digest))
    doc["proof"] = {
        "alg": "Ed25519",
        "kid": kid,
        "issuedAtIso": issued_at,
        "payloadSha256": digest,
        "signatureB64u": b64url_encode(sig),
        "jwksUrl": "https://liebreichsoftware.com/.well-known/jwks.json",
        "verifyUrl": "https://liebreichsoftware.com/verify/",
    }
    return doc, jwks


def test_canonicalization_parity_and_cached_invariance() -> None:
    doc_a = {"b": 100.0, "a": {"z": 0.0, "y": "ümlaut"}, "cached": False, "proof": {"kid": "x"}}
    doc_b = {"a": {"y": "ümlaut", "z": 0}, "b": 100, "cached": True}
    assert canonical_payload_bytes(doc_a) == canonical_payload_bytes(doc_b)
    assert canonical_payload_bytes(doc_a) == b'{"a":{"y":"\xc3\xbcmlaut","z":0},"b":100}'


def test_offline_ed25519_valid_and_cached_replay_valid() -> None:
    doc, jwks = _make_signed_fixture()
    res = verify_attestation_offline(doc, jwks)
    assert res.valid is True
    assert res.status == "VALID"
    assert res.hash_match is True
    assert res.signature_valid is True

    # Cached replay flips `cached: True` and whole-number int 100 -> must STILL verify!
    replay = copy.deepcopy(doc)
    replay["cached"] = True
    replay["accessibilityScore"] = 100
    assert verify_attestation_offline(replay, jwks).valid is True


def test_offline_ed25519_rejects_one_bit_payload_tampering() -> None:
    doc, jwks = _make_signed_fixture()
    tampered = copy.deepcopy(doc)
    tampered["accessibilityScore"] = 99
    res = verify_attestation_offline(tampered, jwks)
    assert res.valid is False
    assert res.status == "TAMPERED"
    assert res.reason == "payload_hash_mismatch"
    assert res.hash_match is False
    assert res.signature_valid is False


def test_offline_ed25519_rejects_tampered_signature_and_unknown_kid() -> None:
    doc, jwks = _make_signed_fixture()

    bad_sig = copy.deepcopy(doc)
    raw = bad_sig["proof"]["signatureB64u"]
    flipped = ("A" if raw[0] != "A" else "B") + raw[1:]
    bad_sig["proof"]["signatureB64u"] = flipped
    res = verify_attestation_offline(bad_sig, jwks)
    assert res.valid is False
    assert res.status == "TAMPERED"
    assert res.reason == "invalid_signature"

    wrong_kid = copy.deepcopy(doc)
    wrong_kid["proof"]["kid"] = "lb-ed25519-unknown"
    res2 = verify_attestation_offline(wrong_kid, jwks)
    assert res2.valid is False
    assert res2.status == "UNKNOWN_KEY"
    assert res2.reason == "unknown_kid"

    no_proof = {k: v for k, v in doc.items() if k != "proof"}
    res3 = verify_attestation_offline(no_proof, jwks)
    assert res3.valid is False
    assert res3.status == "INVALID_PROOF"
    assert res3.reason == "missing_proof"


def test_client_verify_attestation_offline_fetches_and_caches_jwks() -> None:
    doc, jwks = _make_signed_fixture()
    fetches = {"jwks": 0}

    def _tr(method: str, url: str, headers: dict, body: bytes | None, timeout: float):
        assert method == "GET" and url.endswith("/.well-known/jwks.json")
        fetches["jwks"] += 1
        return 200, {}, json.dumps(jwks).encode("utf-8")

    client = LiebreichClient(transport=_tr)
    r1 = client.verify_attestation(doc, offline=True)
    r2 = client.verify_attestation(doc, offline=True)
    assert r1["valid"] is True and r2["valid"] is True
    assert fetches["jwks"] == 1
