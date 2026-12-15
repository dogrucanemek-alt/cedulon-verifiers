"""COSE_Sign1 under the Cedulon profile: untagged, Ed25519 (alg -19),
protected header with content type and an 8-byte kid, empty unprotected header.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import public_value
from .cbor import CborMap, Refusal, decode, encode

ALG_ED25519 = -19
HDR_ALG, HDR_CRIT, HDR_CONTENT_TYPE, HDR_KID = 1, 2, 3, 4
UNDERSTOOD_CRIT = {HDR_ALG, HDR_CONTENT_TYPE, HDR_KID}

CTY_RECEIPT = "application/cedulon-receipt+cbor"
CTY_CHECKPOINT = "application/cedulon-checkpoint+cbor"
CTY_MANIFEST = "application/cedulon-manifest+cbor"


@dataclass(frozen=True)
class Sign1:
    protected: bytes
    header: CborMap
    payload: bytes
    signature: bytes


def utf16_units(text: str) -> int:
    """UTF-16 code units. A code point above U+FFFF counts as two."""
    return sum(2 if ord(char) > 0xFFFF else 1 for char in text)


def hex_bytes(text: object, *, units=None) -> bytes:
    """The lowercase hex an object travels as.

    ``units`` counts the length used for the odd check. The default counts
    code points, which receipts, checkpoints and hybrid keep; the dispute
    and erasure paths pass UTF-16 code units.
    """
    if not isinstance(text, str):
        raise Refusal("hex-not-hex")
    count = len(text) if units is None else units(text)
    if count % 2 == 1:
        raise Refusal("hex-odd")
    for ch in text:
        if ch in "0123456789abcdef":
            continue
        if ch in "ABCDEF":
            raise Refusal("hex-not-lowercase")
        raise Refusal("hex-not-hex")
    return bytes.fromhex(text)


def parse_sign1(octets: bytes) -> Sign1:
    outer = decode(octets)
    if not isinstance(outer, list):
        raise Refusal("cbor-not-array")
    if len(outer) != 4:
        raise Refusal("cose-sign1-length")
    protected, unprotected, payload, signature = outer
    if not isinstance(protected, bytes) or not isinstance(payload, bytes) or not isinstance(signature, bytes):
        raise Refusal("cose-sign1-types")
    if not isinstance(unprotected, CborMap) or len(unprotected.pairs) != 0:
        raise Refusal("cose-sign1-unprotected")
    header = decode(protected)
    if not isinstance(header, CborMap):
        raise Refusal("cose-protected-header")
    _check_protected(header)
    return Sign1(protected, header, payload, signature)


def _check_protected(header: CborMap) -> None:
    if header.get(HDR_ALG) != ALG_ED25519 or type(header.get(HDR_ALG)) is not int:
        raise Refusal("cose-protected-header")
    if not isinstance(header.get(HDR_CONTENT_TYPE), str):
        raise Refusal("cose-protected-header")
    if not isinstance(header.get(HDR_KID), bytes):
        raise Refusal("cose-protected-header")
    if header.has(HDR_CRIT):
        crit = header.get(HDR_CRIT)
        if not isinstance(crit, list) or len(crit) == 0:
            raise Refusal("cose-protected-header")
        seen = set()
        for label in crit:
            if type(label) is not int or label not in UNDERSTOOD_CRIT or label in seen or not header.has(label):
                raise Refusal("cose-protected-header")
            seen.add(label)


def load_public(text: str, kind: type) -> tuple[object, bytes]:
    """The key a public value carries and its SPKI DER, which must be the key's own canonical DER."""
    der = public_value.spki_der(text)
    if not public_value.canonical_spki(der, "ed25519" if kind is Ed25519PublicKey else "ml-dsa-87"):
        raise ValueError("SPKI is not the canonical envelope")
    key = serialization.load_der_public_key(der)
    if not isinstance(key, kind):
        raise ValueError("not the expected key type")
    if key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != der:
        raise ValueError("SPKI is not canonical")
    return key, der


def spki_der(pem: str) -> bytes:
    return load_public(pem, Ed25519PublicKey)[1]


def kid_of(pem: str) -> bytes:
    return hashlib.sha256(spki_der(pem)).digest()[:8]


def verify_sign1(msg: Sign1, pin_pem: str, content_type: str) -> bool:
    """The signature verifies under the pin, the kid names the pin, and the content type is the expected one."""
    if msg.header.get(HDR_CONTENT_TYPE) != content_type:
        return False
    try:
        key, der = load_public(pin_pem, Ed25519PublicKey)
    except ValueError:
        return False
    if msg.header.get(HDR_KID) != hashlib.sha256(der).digest()[:8]:
        return False
    if not isinstance(key, Ed25519PublicKey):
        return False
    to_be_signed = encode(["Signature1", msg.protected, b"", msg.payload])
    try:
        key.verify(msg.signature, to_be_signed)
    except InvalidSignature:
        return False
    return True


def object_hash(octets: bytes) -> str:
    """receiptHash, checkpointHash, manifestHash: SHA-256 of the untagged COSE_Sign1 octets, lowercase hex."""
    return hashlib.sha256(octets).hexdigest()
