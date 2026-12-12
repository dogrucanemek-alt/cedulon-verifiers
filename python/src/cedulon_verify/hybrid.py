"""Hybrid evidence: an Ed25519 classic half and an ML-DSA-87 PQ half over the
same payload (draft-dogru-cedulon-pq-hybrid-01, "Wire format", "Classic half",
"PQ half", "Evidence checks").

Verdict: the wrapper has exactly `hybrid` (the number 1), the role member and
`pqCoseHex`; both halves decode under the profile; the PQ protected header
carries alg -50, the classic content type, a kid and `cedulon-pair` =
[1, [-19, -50], SHA-384 of the whole classic COSE_Sign1]; the payloads are
the same bytes; the presented claims equal the decoded ones; one configured
pair holds both kids; the signature lengths are 64 and 4627; and both
signatures verify, the ML-DSA one with an empty context.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

from .cbor import CborMap, Refusal, decode, encode
from .cose import CTY_CHECKPOINT, CTY_RECEIPT, hex_bytes
from .receipt import decode_claims

ROLE_CTY = {"receipt": CTY_RECEIPT, "checkpoint": CTY_CHECKPOINT}
PAIR_LABEL = "cedulon-pair"
CLASSIC_LABELS = {1, 2, 3, 4}
PQ_LABELS = {1, 2, 3, 4, PAIR_LABEL}
CRIT_ALLOWED = {1, 3, 4}
HEX_MAX = 131072
HASH = re.compile(r"[0-9a-f]{64}")
CLASSIC_MEMBERS = {"claims", "coseHex", "encoding", "signature", "publicKeyPem"}


@dataclass
class HybridResult:
    ok: bool
    code: str | None = None
    detail: str | None = None


def _fail(code: str, detail: str) -> HybridResult:
    return HybridResult(False, code, detail)


def _sign1(octets: bytes):
    outer = decode(octets)
    if not isinstance(outer, list):
        raise Refusal("cbor-not-array")
    if len(outer) != 4:
        raise Refusal("cose-sign1-length")
    protected, unprotected, payload, signature = outer
    if not all(isinstance(x, bytes) for x in (protected, payload, signature)):
        raise Refusal("cose-sign1-types")
    if not isinstance(unprotected, CborMap) or unprotected.pairs:
        raise Refusal("cose-sign1-unprotected")
    header = decode(protected)
    if not isinstance(header, CborMap):
        raise Refusal("cose-protected-header")
    return protected, header, payload, signature


def _labels_within(header: CborMap, allowed: set) -> bool:
    """Every protected label is one of `allowed`. A label that is neither an
    integer nor text (a byte string, array, map, bool or null) is not a profile
    label: it is refused by type, before any set or equality treats True as 1
    or an array as unhashable."""
    for key, _ in header.pairs:
        if isinstance(key, bool) or not isinstance(key, (int, str)) or key not in allowed:
            return False
    return True


def _crit_ok(header: CborMap) -> bool:
    if not header.has(2):
        return True
    crit = header.get(2)
    if not isinstance(crit, list) or not crit:
        return False
    seen = set()
    for label in crit:
        if type(label) is not int or label not in CRIT_ALLOWED or label in seen or not header.has(label):
            return False
        seen.add(label)
    return True


def _kid(der: bytes) -> bytes:
    return hashlib.sha256(der).digest()[:8]


def _spki(pem: str) -> bytes:
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def verify_hybrid(evidence: object, pairs: list[dict], role: str = "receipt") -> HybridResult:
    """`pairs` is the configured list of {"ed25519Spki": PEM, "mlDsa87Spki": PEM} for this role."""
    other_role = "checkpoint" if role == "receipt" else "receipt"
    if not isinstance(evidence, dict):
        return _fail("pq-suite-mismatch", "wrapper-members")
    # 1. Wrapper shape.
    if "hybrid" not in evidence:
        if CLASSIC_MEMBERS & evidence.keys():
            return _fail("pq-signature-missing", "legacy-object")
        return _fail("pq-suite-mismatch", "wrapper-members")
    version = evidence["hybrid"]
    if isinstance(version, bool) or not isinstance(version, (int, float)) or version != 1:
        return _fail("pq-suite-mismatch", "wrapper-version")
    if role not in evidence and other_role in evidence:
        return _fail("pq-suite-mismatch", "wrapper-role")
    if set(evidence.keys()) - {"hybrid", role, "pqCoseHex"}:
        return _fail("pq-suite-mismatch", "wrapper-members")
    inner = evidence.get(role)
    if not isinstance(inner, dict):
        return _fail("pq-suite-mismatch", "wrapper-members")
    pq_hex = evidence.get("pqCoseHex")
    if "pqCoseHex" not in evidence or pq_hex == "":
        return _fail("pq-signature-missing", "pq-absent")
    if not isinstance(pq_hex, str):
        return _fail("pq-signature-bad", "pq-hex-type")
    # 2. PQ hex length.
    if len(pq_hex) > HEX_MAX:
        return _fail("pq-signature-bad", "pq-hex-too-long")
    # 3. Classic hex and decode.
    classic_hex = inner.get("coseHex")
    if not isinstance(classic_hex, str) or classic_hex == "":
        return _fail("pq-suite-mismatch", "classic-hex-absent")
    if len(classic_hex) > HEX_MAX:
        return _fail("pq-suite-mismatch", "classic-hex-too-long")
    try:
        classic_bytes = hex_bytes(classic_hex)
        c_protected, c_header, c_payload, c_signature = _sign1(classic_bytes)
    except Refusal as refusal:
        return _fail("pq-suite-mismatch", refusal.name)
    # 4. PQ hex and decode.
    try:
        pq_bytes = hex_bytes(pq_hex)
        p_protected, p_header, p_payload, p_signature = _sign1(pq_bytes)
    except Refusal as refusal:
        return _fail("pq-signature-bad", refusal.name)
    # 5. Profile: labels, then algorithms and content types, then payload and pair digest.
    if not _labels_within(c_header, CLASSIC_LABELS) or not _labels_within(p_header, PQ_LABELS):
        return _fail("pq-suite-mismatch", "labels")
    if not _crit_ok(c_header) or not _crit_ok(p_header):
        return _fail("pq-suite-mismatch", "crit")
    if c_header.get(1) != -19 or type(c_header.get(1)) is not int or p_header.get(1) != -50 or type(p_header.get(1)) is not int:
        return _fail("pq-suite-mismatch", "alg")
    cty = ROLE_CTY[role]
    if c_header.get(3) != cty or p_header.get(3) != cty:
        return _fail("pq-suite-mismatch", "content-type")
    if not isinstance(c_header.get(4), bytes) or not isinstance(p_header.get(4), bytes):
        return _fail("pq-suite-mismatch", "kid")
    if p_payload != c_payload:
        return _fail("pq-suite-mismatch", "payload")
    pair = p_header.get(PAIR_LABEL)
    expected_pair = [1, [-19, -50], hashlib.sha384(classic_bytes).digest()]
    if not isinstance(pair, list) or encode(pair) != encode(expected_pair):
        return _fail("pq-suite-mismatch", "pair")
    # 6. Presented claims (receipt role).
    if role == "receipt":
        if inner.get("encoding") != "cose":
            return _fail("pq-suite-mismatch", "encoding")
        claims = inner.get("claims")
        if not isinstance(claims, dict):
            return _fail("pq-suite-mismatch", "claims")
        try:
            decoded = decode_claims(c_payload)
        except (Refusal, ValueError):
            return _fail("pq-suite-mismatch", "claims")
        if not HASH.fullmatch(decoded["policyHash"]):
            return _fail("pq-suite-mismatch", "claims")
        for name in ("manifestHash", "prevReceiptHash"):
            if decoded[name] is not None and not HASH.fullmatch(decoded[name]):
                return _fail("pq-suite-mismatch", "claims")
        if claims != decoded or any(type(claims[k]) is not type(decoded[k]) for k in decoded):
            return _fail("pq-suite-mismatch", "claims")
    else:
        return _fail("pq-suite-mismatch", "role-not-supported")
    # 7. A configured pair holding both kids.
    chosen = None
    for entry in pairs:
        try:
            ed_der, pq_der = _spki(entry["ed25519Spki"]), _spki(entry["mlDsa87Spki"])
        except (ValueError, KeyError):
            continue
        if _kid(ed_der) == c_header.get(4) and _kid(pq_der) == p_header.get(4):
            chosen = entry
            break
    if chosen is None:
        return _fail("issuer-key-mismatch", "kid")
    # 8. Signature lengths, PQ first.
    if len(p_signature) != 4627:
        return _fail("pq-signature-bad", "pq-signature-length")
    if len(c_signature) != 64:
        return _fail("classic-signature-bad", "classic-signature-length")
    # 9. Ed25519, then ML-DSA-87 with an empty context.
    ed_key = serialization.load_pem_public_key(chosen["ed25519Spki"].encode("ascii"))
    pq_key = serialization.load_pem_public_key(chosen["mlDsa87Spki"].encode("ascii"))
    if not isinstance(ed_key, Ed25519PublicKey) or not isinstance(pq_key, MLDSA87PublicKey):
        return _fail("issuer-key-mismatch", "kid")
    try:
        ed_key.verify(c_signature, encode(["Signature1", c_protected, b"", c_payload]))
    except InvalidSignature:
        return _fail("classic-signature-bad", "classic-verify")
    try:
        pq_key.verify(p_signature, encode(["Signature1", p_protected, b"", p_payload]))
    except InvalidSignature:
        return _fail("pq-signature-bad", "pq-verify")
    return HybridResult(True)
