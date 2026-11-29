"""Ed25519 Proof-Carrying Attestation helpers (`liebreich-attestation-v1`).

Matches Liebreich Software's live server specification byte-for-byte:
1. Strip top-level keys `"proof"` and `"cached"`.
2. Recursively canonicalize: sort object keys lexicographically, normalize whole-number
   finite floats (`100.0 -> 100`, `0.0 -> 0`) for Python/JS parity, reject `NaN`/`Infinity`,
   serialize compact UTF-8 JSON (`separators=(",", ":")`, `ensure_ascii=False`).
3. Compute `payloadSha256 = sha256(canonical_bytes).hexdigest()`.
4. Construct UTF-8 signing input:
       f"liebreich-attestation-v1\\n{kid}\\n{issuedAtIso}\\n{payloadSha256}"
5. Verify 64-byte raw Ed25519 signature (`proof.signatureB64u`) against the matching
   RFC 8037 OKP/Ed25519 JWK from `https://liebreichsoftware.com/.well-known/jwks.json`.

Zero mandatory runtime dependencies:
- Canonicalization and SHA-256 verification use Python stdlib only.
- Offline Ed25519 verification uses optional `cryptography` (`pip install "liebreich[crypto]"`),
  or callers can verify online via `client.verify_attestation(payload)`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

ATTESTATION_DOMAIN_PREFIX = "liebreich-attestation-v1"
SIGNING_SPEC = "liebreich-attestation-v1\\n<kid>\\n<issuedAtIso>\\n<payloadSha256>"
DEFAULT_JWKS_URL = "https://liebreichsoftware.com/.well-known/jwks.json"
DEFAULT_EXCLUDED_FIELDS: tuple[str, ...] = ("proof", "cached")
_B64U_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")
_HEX_LOWER = frozenset("0123456789abcdef")


@dataclass(frozen=True)
class AttestationVerification:
    """Structured result of an offline Ed25519 attestation check."""

    valid: bool
    status: str
    reason: str | None = None
    alg: str | None = None
    kid: str | None = None
    issued_at_iso: str | None = None
    tool: str | None = None
    expected_payload_sha256: str | None = None
    computed_payload_sha256: str | None = None
    hash_match: bool = False
    signature_valid: bool = False
    jwks_url: str = DEFAULT_JWKS_URL
    verified_offline: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "status": self.status,
            "reason": self.reason,
            "alg": self.alg,
            "kid": self.kid,
            "issuedAtIso": self.issued_at_iso,
            "tool": self.tool,
            "expectedPayloadSha256": self.expected_payload_sha256,
            "computedPayloadSha256": self.computed_payload_sha256,
            "hashMatch": self.hash_match,
            "signatureValid": self.signature_valid,
            "jwksUrl": self.jwks_url,
            "signingSpec": SIGNING_SPEC,
            "verifiedOffline": self.verified_offline,
        }


def b64url_encode(raw: bytes) -> str:
    """Encode raw bytes to unpadded RFC 4648 base64url string."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    """Strictly decode RFC 4648 base64url text into raw bytes."""
    if not isinstance(data, str) or not data:
        raise ValueError("empty_base64url")
    if any(ch not in _B64U_ALPHABET for ch in data):
        raise ValueError("invalid_base64url_chars")
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _canonicalize_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float cannot be canonically serialized")
        if value == 0.0:
            return 0
        if value.is_integer() and abs(value) <= 9007199254740991:
            return int(value)
        return value
    if isinstance(value, Mapping):
        return {
            str(k): _canonicalize_value(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_canonicalize_value(item) for item in value]
    raise TypeError(f"Unsupported type in attestation payload: {type(value).__name__}")


def canonical_payload_bytes(
    payload: Mapping[str, Any],
    *,
    exclude_keys: Sequence[str] = DEFAULT_EXCLUDED_FIELDS,
) -> bytes:
    """Serialize response payload deterministically matching Liebreich's server canonicalizer."""
    excluded = set(exclude_keys)
    stripped = {k: v for k, v in payload.items() if k not in excluded}
    normalized = _canonicalize_value(stripped)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_payload_sha256(
    payload: Mapping[str, Any],
    *,
    exclude_keys: Sequence[str] = DEFAULT_EXCLUDED_FIELDS,
) -> str:
    """Return lowercase 64-hex SHA-256 digest of the canonical payload bytes."""
    return hashlib.sha256(
        canonical_payload_bytes(payload, exclude_keys=exclude_keys)
    ).hexdigest()


def build_signing_input(kid: str, issued_at_iso: str, payload_sha256: str) -> bytes:
    """Build exact UTF-8 signing transcript for `liebreich-attestation-v1`."""
    return f"{ATTESTATION_DOMAIN_PREFIX}\n{kid}\n{issued_at_iso}\n{payload_sha256}".encode("utf-8")


def _find_ed25519_jwk(jwks: Mapping[str, Any], kid: str) -> Mapping[str, Any] | None:
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        return None
    for entry in keys:
        if (
            isinstance(entry, Mapping)
            and entry.get("kty") == "OKP"
            and entry.get("crv") == "Ed25519"
            and str(entry.get("kid") or "") == kid
            and isinstance(entry.get("x"), str)
        ):
            return entry
    return None


def verify_attestation_offline(
    payload: Mapping[str, Any],
    jwks: Mapping[str, Any],
    *,
    detached_proof: Mapping[str, Any] | None = None,
    exclude_keys: Sequence[str] = DEFAULT_EXCLUDED_FIELDS,
) -> AttestationVerification:
    """Verify a signed Liebreich JSON report strictly offline using RFC 8037 OKP/Ed25519 JWKS.

    Requires optional `cryptography` (`pip install "liebreich[crypto]"`).
    Always validates the Ed25519 signature over the *computed* payload SHA-256 so any
    1-bit modification to the payload fails verification cleanly.
    """
    if not isinstance(payload, Mapping):
        return AttestationVerification(valid=False, status="INVALID_PROOF", reason="invalid_payload")

    tool = payload.get("tool") if isinstance(payload.get("tool"), str) else None
    try:
        computed_sha = compute_payload_sha256(payload, exclude_keys=exclude_keys)
    except (TypeError, ValueError):
        return AttestationVerification(
            valid=False,
            status="INVALID_PROOF",
            reason="non_canonical_payload",
            tool=tool,
        )

    proof = detached_proof if detached_proof is not None else payload.get("proof")
    if not isinstance(proof, Mapping):
        return AttestationVerification(
            valid=False,
            status="INVALID_PROOF",
            reason="missing_proof",
            tool=tool,
            computed_payload_sha256=computed_sha,
        )

    alg = proof.get("alg")
    kid = proof.get("kid")
    issued_at = proof.get("issuedAtIso")
    expected_sha = proof.get("payloadSha256")
    sig_b64u = proof.get("signatureB64u")
    jwks_url = str(proof.get("jwksUrl") or DEFAULT_JWKS_URL)

    alg_s = alg if isinstance(alg, str) else None
    kid_s = kid if isinstance(kid, str) else None
    issued_s = issued_at if isinstance(issued_at, str) else None
    expected_s = expected_sha if isinstance(expected_sha, str) else None

    if alg != "Ed25519":
        return AttestationVerification(
            valid=False,
            status="INVALID_PROOF",
            reason="unsupported_alg",
            alg=alg_s,
            kid=kid_s,
            issued_at_iso=issued_s,
            tool=tool,
            expected_payload_sha256=expected_s,
            computed_payload_sha256=computed_sha,
            jwks_url=jwks_url,
        )

    if not all(isinstance(v, str) and v.strip() for v in (kid, issued_at, expected_sha, sig_b64u)):
        return AttestationVerification(
            valid=False,
            status="INVALID_PROOF",
            reason="malformed_proof",
            alg=alg_s,
            kid=kid_s,
            issued_at_iso=issued_s,
            tool=tool,
            expected_payload_sha256=expected_s,
            computed_payload_sha256=computed_sha,
            jwks_url=jwks_url,
        )

    assert isinstance(kid, str) and isinstance(issued_at, str) and isinstance(expected_sha, str) and isinstance(sig_b64u, str)
    if len(expected_sha) != 64 or any(c not in _HEX_LOWER for c in expected_sha):
        return AttestationVerification(
            valid=False,
            status="INVALID_PROOF",
            reason="malformed_proof",
            alg="Ed25519",
            kid=kid,
            issued_at_iso=issued_at,
            tool=tool,
            expected_payload_sha256=expected_sha,
            computed_payload_sha256=computed_sha,
            jwks_url=jwks_url,
        )

    hash_match = hmac.compare_digest(computed_sha, expected_sha)
    jwk = _find_ed25519_jwk(jwks, kid)
    if jwk is None:
        return AttestationVerification(
            valid=False,
            status="UNKNOWN_KEY",
            reason="unknown_kid",
            alg="Ed25519",
            kid=kid,
            issued_at_iso=issued_at,
            tool=tool,
            expected_payload_sha256=expected_sha,
            computed_payload_sha256=computed_sha,
            hash_match=hash_match,
            jwks_url=jwks_url,
        )

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise RuntimeError(
            "Offline Ed25519 verification requires 'cryptography'. "
            "Install via `pip install cryptography` or call `client.verify_attestation(payload)`."
        ) from exc

    try:
        pub_raw = b64url_decode(str(jwk["x"]))
        if len(pub_raw) != 32:
            raise ValueError("invalid_pub_key_len")
        pub_key = Ed25519PublicKey.from_public_bytes(pub_raw)
        sig_raw = b64url_decode(sig_b64u)
        if len(sig_raw) != 64:
            raise ValueError("invalid_sig_len")
    except Exception:
        return AttestationVerification(
            valid=False,
            status="TAMPERED",
            reason="invalid_signature",
            alg="Ed25519",
            kid=kid,
            issued_at_iso=issued_at,
            tool=tool,
            expected_payload_sha256=expected_sha,
            computed_payload_sha256=computed_sha,
            hash_match=hash_match,
            signature_valid=False,
            jwks_url=jwks_url,
        )

    signing_input = build_signing_input(kid, issued_at, computed_sha)
    try:
        pub_key.verify(sig_raw, signing_input)
        sig_valid = True
    except InvalidSignature:
        sig_valid = False

    if hash_match and sig_valid:
        return AttestationVerification(
            valid=True,
            status="VALID",
            reason=None,
            alg="Ed25519",
            kid=kid,
            issued_at_iso=issued_at,
            tool=tool,
            expected_payload_sha256=expected_sha,
            computed_payload_sha256=computed_sha,
            hash_match=True,
            signature_valid=True,
            jwks_url=jwks_url,
        )

    return AttestationVerification(
        valid=False,
        status="TAMPERED",
        reason="payload_hash_mismatch" if not hash_match else "invalid_signature",
        alg="Ed25519",
        kid=kid,
        issued_at_iso=issued_at,
        tool=tool,
        expected_payload_sha256=expected_sha,
        computed_payload_sha256=computed_sha,
        hash_match=hash_match,
        signature_valid=sig_valid,
        jwks_url=jwks_url,
    )
