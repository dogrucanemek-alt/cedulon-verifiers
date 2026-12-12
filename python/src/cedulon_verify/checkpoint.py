"""Epoch checkpoint verification (draft-dogru-cedulon-checkpoint-02,
"Checkpoint claims"; draft-dogru-cedulon-core-08, "Claim labels" and
"The presented form").

A checkpoint verifies when `coseHex` is lowercase hex of an untagged
COSE_Sign1 the profile accepts; the signature verifies under the pinned
issuer key with content type application/cedulon-checkpoint+cbor and a kid
naming that key; the seven claims are present with their types (`totals`
is a map of text to text, or null for a redaction inside the signature);
the hash claims are 64 lowercase hex digits; and the presented `claims`
equal the decoded claim set. A further signed label is ignored. A
checkpoint does not read `encoding`.

Window order, counts, heads and totals against receipts are audit steps,
not part of verifying one checkpoint.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .cbor import CborMap, Refusal, decode
from .cose import CTY_CHECKPOINT, hex_bytes, object_hash, parse_sign1, verify_sign1
from .public_value import same_number

LABELS = {
    "epoch": -70101,
    "startMs": -70102,
    "endMs": -70103,
    "receiptCount": -70104,
    "chainHeadHash": -70105,
    "totals": -70106,
    "prevCheckpointHash": -70107,
}
UINTS = ("epoch", "startMs", "endMs", "receiptCount")
HASH = re.compile(r"[0-9a-f]{64}")


@dataclass
class CheckpointResult:
    ok: bool
    reason: str | None = None
    claims: dict | None = None
    checkpoint_hash: str | None = None


def decode_checkpoint_claims(payload: bytes) -> dict:
    claim_map = decode(payload)
    if not isinstance(claim_map, CborMap):
        raise Refusal("cbor-not-map")
    out = {}
    for name, label in LABELS.items():
        if not claim_map.has(label):
            raise ValueError(f"missing-{name}")
        out[name] = claim_map.get(label)
    for name in UINTS:
        if type(out[name]) is not int or out[name] < 0:
            raise ValueError(f"malformed-{name}")
    for name in ("chainHeadHash", "prevCheckpointHash"):
        value = out[name]
        if value is not None and (not isinstance(value, str) or not HASH.fullmatch(value)):
            raise ValueError(f"malformed-{name}")
    totals = out["totals"]
    if totals is not None:
        if not isinstance(totals, CborMap):
            raise ValueError("malformed-totals")
        as_dict = {}
        for currency, amount in totals.pairs:
            if not isinstance(currency, str) or not isinstance(amount, str):
                raise ValueError("malformed-totals")
            as_dict[currency] = amount
        out["totals"] = as_dict
    return out


def _same_json(presented: object, decoded: object) -> bool:
    if type(decoded) is int:
        return same_number(presented, decoded)
    if type(presented) is not type(decoded):
        return False
    if isinstance(decoded, dict):
        return presented.keys() == decoded.keys() and all(_same_json(presented[k], decoded[k]) for k in decoded)
    return presented == decoded


def verify_checkpoint(presented: dict, issuer_pin_pem: str) -> CheckpointResult:
    if not isinstance(presented, dict):
        return CheckpointResult(False, "presented-object-malformed")
    try:
        octets = hex_bytes(presented.get("coseHex"))
        msg = parse_sign1(octets)
    except Refusal as refusal:
        return CheckpointResult(False, refusal.name)
    if not verify_sign1(msg, issuer_pin_pem, CTY_CHECKPOINT):
        return CheckpointResult(False, "signature")
    try:
        claims = decode_checkpoint_claims(msg.payload)
    except Refusal as refusal:
        return CheckpointResult(False, refusal.name)
    except ValueError as grammar:
        return CheckpointResult(False, str(grammar))
    if not _same_json(presented.get("claims"), claims):
        return CheckpointResult(False, "claims-differ")
    return CheckpointResult(True, None, claims, object_hash(octets))
