"""Spend Receipt verification (draft-dogru-cedulon-core, "Spend Receipt",
"Claim labels", "The presented form").

A receipt verifies when: `encoding` is "cose"; `coseHex` is lowercase hex of
an untagged COSE_Sign1 that the profile accepts; the signature verifies under
the pinned issuer key with content type application/cedulon-receipt+cbor and
a kid naming that key; all twelve claims are present with their types; the
nonce is at least 16 UTF-8 bytes; `noManifest` is true exactly when
`manifestHash` is null; `outcome` is settled or aborted; and the presented
`claims` equal the decoded claim set.

The amount grammar, the hash grammar and a settled receipt without a ref are
not signature checks: the audit reports them as findings (`malformed-amount`,
`malformed-policy-hash` and its siblings, `settled-without-ref`). They are
returned in `findings`, beside a receipt that verifies.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .cbor import CborMap, Refusal, decode
from .cose import CTY_RECEIPT, hex_bytes, object_hash, parse_sign1, verify_sign1
from .public_value import same_number

LABELS = {
    "payer": -70001,
    "payee": -70002,
    "amount": -70003,
    "currency": -70004,
    "policyHash": -70005,
    "manifestHash": -70006,
    "noManifest": -70007,
    "x402PaymentRef": -70008,
    "timestampMs": -70009,
    "nonce": -70010,
    "prevReceiptHash": -70011,
    "outcome": -70012,
}

AMOUNT = re.compile(r"0|[1-9][0-9]*")
HASH = re.compile(r"[0-9a-f]{64}")
NONCE_MIN_BYTES = 16


@dataclass
class ReceiptResult:
    ok: bool
    reason: str | None = None
    claims: dict | None = None
    receipt_hash: str | None = None
    findings: list = field(default_factory=list)


def decode_claims(payload: bytes) -> dict:
    """The twelve receipt claims, typed, or a refusal / grammar failure."""
    claim_map = decode(payload)
    if not isinstance(claim_map, CborMap):
        raise Refusal("cbor-not-map")
    out = {}
    for name, label in LABELS.items():
        if not claim_map.has(label):
            raise ValueError(f"missing-{name}")
        out[name] = claim_map.get(label)
    for name in ("payer", "payee", "amount", "currency", "nonce", "outcome", "policyHash"):
        if not isinstance(out[name], str):
            raise ValueError(f"malformed-{name}")
    for name in ("manifestHash", "x402PaymentRef", "prevReceiptHash"):
        if out[name] is not None and not isinstance(out[name], str):
            raise ValueError(f"malformed-{name}")
    if type(out["noManifest"]) is not bool:
        raise ValueError("malformed-noManifest")
    if type(out["timestampMs"]) is not int or out["timestampMs"] < 0:
        raise ValueError("malformed-timestampMs")
    if out["noManifest"] != (out["manifestHash"] is None):
        raise ValueError("no-manifest-mismatch")
    if out["outcome"] not in ("settled", "aborted"):
        raise ValueError("malformed-outcome")
    if len(out["nonce"].encode("utf-8")) < NONCE_MIN_BYTES:
        raise ValueError("nonce-too-short")
    return out


def claim_findings(claims: dict) -> list[str]:
    """Audit findings a verified receipt can still carry (draft, Finding Codes)."""
    found = []
    if not AMOUNT.fullmatch(claims["amount"]):
        found.append("malformed-amount")
    if not HASH.fullmatch(claims["policyHash"]):
        found.append("malformed-policy-hash")
    if claims["manifestHash"] is not None and not HASH.fullmatch(claims["manifestHash"]):
        found.append("malformed-manifest-hash")
    if claims["prevReceiptHash"] is not None and not HASH.fullmatch(claims["prevReceiptHash"]):
        found.append("malformed-prev-receipt-hash")
    if claims["outcome"] == "settled" and claims["x402PaymentRef"] is None:
        found.append("settled-without-ref")
    return found


def _same_json(presented: object, decoded: object) -> bool:
    """JSON equality with the types the presented form fixes (no bool/int mixing).
    A number compares by its binary64 value."""
    if type(decoded) is int:
        return same_number(presented, decoded)
    if type(presented) is not type(decoded):
        return False
    if isinstance(decoded, dict):
        return presented.keys() == decoded.keys() and all(_same_json(presented[k], decoded[k]) for k in decoded)
    return presented == decoded


def verify_receipt(presented: dict, issuer_pin_pem: str) -> ReceiptResult:
    if not isinstance(presented, dict):
        return ReceiptResult(False, "presented-object-malformed")
    if presented.get("encoding") != "cose":
        return ReceiptResult(False, "receipt-not-cose")
    try:
        octets = hex_bytes(presented.get("coseHex"))
        msg = parse_sign1(octets)
    except Refusal as refusal:
        return ReceiptResult(False, refusal.name)
    if not verify_sign1(msg, issuer_pin_pem, CTY_RECEIPT):
        return ReceiptResult(False, "signature")
    try:
        claims = decode_claims(msg.payload)
    except Refusal as refusal:
        return ReceiptResult(False, refusal.name)
    except ValueError as grammar:
        return ReceiptResult(False, str(grammar))
    if not _same_json(presented.get("claims"), claims):
        return ReceiptResult(False, "claims-differ")
    return ReceiptResult(True, None, claims, object_hash(octets), claim_findings(claims))
