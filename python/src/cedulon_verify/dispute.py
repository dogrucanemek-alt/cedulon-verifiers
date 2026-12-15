"""Dispute opening, disclosure record, and recipient retention.

The opening and the retention statement are COSE_Sign1 messages. The disclosure
record is a hybrid COSE_Sign1 in the receipt slot. Content types are
``application/cedulon-dispute-opening``, ``application/cedulon-disclosure-record``
and ``application/cedulon-recipient-retention``. Trust is the caller's pins and
the configured receipt pair, not a key carried in the evidence.

An opening or a disclosure returns ok and, when refused, a code. A dispute
returns the report: ok, guarantee, refused when set, and the finding and
warning codes.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field

from .cbor import CborMap, Refusal, decode
from .cose import hex_bytes, spki_der, utf16_units
from .erasure import (
    HEX_MAX,
    _classic_der_ok,
    _classic_ok,
    _is_one,
    _policy,
    _pq_chosen,
    _pq_signature,
    _pq_suite,
    _read_classic,
)

CTY_OPENING = "application/cedulon-dispute-opening"
CTY_DISCLOSURE = "application/cedulon-disclosure-record"
CTY_RETENTION = "application/cedulon-recipient-retention"

OPENING_LABELS = (-70601, -70602, -70603, -70604, -70605, -70606)
DISCLOSURE_LABELS = (-70701, -70702, -70703, -70704, -70705, -70706, -70707)
RETENTION_LABELS = (-70801, -70802, -70803, -70804, -70805, -70806)

STRUCTURAL = frozenset({
    "policyHash",
    "manifestHash",
    "noManifest",
    "timestampMs",
    "nonce",
    "prevReceiptHash",
    "outcome",
})

CHECK_CLAIMS = {
    "chain": (),
    "window": (),
    "count": (),
    "totals": ("amount", "currency"),
    "checkpoint-head": (),
    "checkpoint-chain": (),
    "equivocation": (),
    "manifest-terms": ("amount", "currency", "payee"),
    "manifest-cover": (),
    "manifest-pin": (),
    "manifest-body": (),
    "hash-grammar": (),
    "ref-sieve": ("x402PaymentRef",),
    "boundary": ("amount", "currency", "x402PaymentRef"),
    "duplicate-ref": ("x402PaymentRef",),
    "duplicate-nonce": ("x402PaymentRef",),
    "step-8-match": ("amount", "currency", "x402PaymentRef"),
    "step-8-completeness": ("x402PaymentRef",),
    "repeated-ref": ("amount", "currency", "x402PaymentRef"),
    "beneficiary": ("payee",),
    "counterparty-unbound": (),
    "countersign": ("payee",),
    "delivery": (),
    "aborted": (),
    "extract-rows": (),
    "extract-signature": (),
    "extract-scope": (),
    "issuer-pin": (),
    "retention-audience": (),
    "checkpoint-time-anchor": (),
    "extract-time-anchor": (),
    "witness": (),
    "receipt-payload": ("amount", "currency", "payee", "payer", "x402PaymentRef"),
    "decision-match": (),
    "decision-expects-row": (),
    "decision-duplicate-ref": (),
    "decision-aggregate": (),
    "decision-chain": (),
    "decision-window": (),
}

HASH = re.compile(r"[0-9a-f]{64}")
CLAIM_NAME = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}")
MAX_ROWS = 256
MAX_NAMES = 32
MAX_SAFE = 2**53 - 1
_MISSING = object()
_BOUND = frozenset({"retention-until-exceeded", "retention-claim-undisclosed"})


@dataclass
class Verdict:
    ok: bool
    code: str | None = None


@dataclass
class Report:
    ok: bool
    guarantee: str
    refused: str | None = None
    findings: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def claims_read_by(checks) -> set[str]:
    out: set[str] = set()
    for name in checks:
        row = CHECK_CLAIMS.get(name)
        if row is not None:
            out.update(row)
    return out


def claim_refusal(name: str, requested, checks) -> str | None:
    """The first of structural-claim, claim-not-requested, claim-outside-check."""
    if name in STRUCTURAL:
        return "structural-claim"
    if name not in requested:
        return "claim-not-requested"
    if name not in claims_read_by(checks):
        return "claim-outside-check"
    return None


def check_name(name: object) -> str:
    if type(name) is not str or not _text_ok(name, 64):
        return "dispute-shape"
    if name not in CHECK_CLAIMS:
        return "unknown-check"
    return "ok"


def verify_opening(opening: object, pins: object, held_receipt_hashes: object) -> Verdict:
    """Verify a dispute opening under the pins and the held receipt hashes."""
    try:
        result = _opening(opening, pins, held_receipt_hashes)
    except (Refusal, ValueError, TypeError):
        return Verdict(False, "dispute-shape")
    return Verdict(result.ok, result.code)


def verify_disclosure(record: object, opening: object, policy: object, pins: object, held_receipt_hashes: object) -> Verdict:
    """Verify a disclosure record against its opening, the policy, the pins and the held hashes."""
    try:
        result = _disclosure(record, opening, policy, pins, held_receipt_hashes)
    except (Refusal, ValueError, TypeError):
        return Verdict(False, "dispute-shape")
    return Verdict(result.ok, result.code)


def verify_dispute(opening: object, disclosure: object, pins: object, held_receipt_hashes: object, policy: object, retention=_MISSING) -> Report:
    """Verify a dispute chain. Omit retention when the recipient stated none. None is a present null."""
    try:
        return _dispute(opening, disclosure, pins, held_receipt_hashes, policy, retention)
    except (Refusal, ValueError, TypeError):
        return _refused("dispute-shape")


class _Opening:
    def __init__(self, ok: bool, code: str | None = None, claims=None, digest: str | None = None):
        self.ok = ok
        self.code = code
        self.claims = claims
        self.digest = digest


class _Disclosure:
    def __init__(self, ok: bool, code: str | None = None, claims=None, opening=None, cose: bytes | None = None, digest: str | None = None):
        self.ok = ok
        self.code = code
        self.claims = claims
        self.opening = opening
        self.cose = cose
        self.digest = digest


class _Retention:
    def __init__(self, ok: bool, code: str | None = None, claims=None):
        self.ok = ok
        self.code = code
        self.claims = claims


def _refused(code: str) -> Report:
    return Report(False, "conditional", code, [], [])


def _text_ok(value: object, limit: int) -> bool:
    if type(value) is not str:
        return False
    units = 0
    for char in value:
        code = ord(char)
        if code < 0x20 or code == 0x7F or 0xD800 <= code <= 0xDFFF:
            return False
        units += 2 if code > 0xFFFF else 1
    return 1 <= units <= limit


def _uint(value: object):
    if type(value) is bool or not isinstance(value, (int, float)):
        return None
    if type(value) is float:
        if not value.is_integer():
            return None
        value = int(value)
    if 0 <= value <= MAX_SAFE:
        return value
    return None


def _same_hash(left: object, right: object) -> bool:
    if type(left) is not str or type(right) is not str:
        return False
    if HASH.fullmatch(left) is None or HASH.fullmatch(right) is None:
        return False
    return hmac.compare_digest(left, right)


def _thumb(pem: str):
    try:
        return hashlib.sha256(spki_der(pem)).hexdigest()
    except ValueError:
        return None


def _pin_list(value: object):
    if type(value) is str:
        return [value]
    if type(value) is not list or any(type(item) is not str for item in value):
        return None
    return list(value)


def _roots(pins: object):
    if type(pins) is not dict:
        return None
    if not all(name in pins for name in ("issuerRootPem", "payeeRootPem", "arbiterPem")):
        return None
    issuer = _pin_list(pins["issuerRootPem"])
    payee = _pin_list(pins["payeeRootPem"])
    arbiter = _pin_list(pins["arbiterPem"])
    if issuer is None or payee is None or arbiter is None:
        return None
    return issuer, payee, arbiter


def _held_list(value: object):
    if type(value) is not list or any(type(item) is not str for item in value):
        return None
    return list(value)


def _strings(value: object, low: int, high: int):
    if type(value) is not list or not low <= len(value) <= high:
        return None
    if any(type(item) is not str for item in value):
        return None
    return list(value)


def _sorted_unique(raw: list[str], ordered: bool):
    ordered_rows = sorted(raw)
    if any(ordered_rows[i] == ordered_rows[i - 1] for i in range(1, len(ordered_rows))):
        return None
    if ordered and raw != ordered_rows:
        return None
    return raw if ordered else ordered_rows


def _dispute_id(value: object, allow_empty: bool):
    if type(value) is not str or value == "":
        if allow_empty and value == "":
            return "", None
        return None, "missing-dispute-id"
    if not _text_ok(value, 256):
        return None, "dispute-shape"
    return value, None


def _hash_list(value: object, ordered: bool):
    raw = _strings(value, 1, MAX_ROWS)
    if raw is None:
        return None, "dispute-shape"
    for item in raw:
        if HASH.fullmatch(item) is None:
            return None, "malformed-receipt-hash"
    kept = _sorted_unique(raw, ordered)
    if kept is None:
        return None, "dispute-shape"
    return kept, None


def _thumbs(value: object, allow_empty: bool, ordered: bool):
    if type(value) is not list:
        return None, "dispute-shape"
    if len(value) == 0 and allow_empty:
        return [], None
    raw = _strings(value, 1, MAX_ROWS)
    if raw is None:
        return None, "dispute-shape"
    for item in raw:
        if HASH.fullmatch(item) is None:
            return None, "malformed-thumbprint"
    kept = _sorted_unique(raw, ordered)
    if kept is None:
        return None, "dispute-shape"
    return kept, None


def _names(value: object, ordered: bool):
    if type(value) is not list or len(value) > MAX_NAMES:
        return None, "dispute-shape"
    if any(type(item) is not str or CLAIM_NAME.fullmatch(item) is None for item in value):
        return None, "dispute-shape"
    kept = _sorted_unique(list(value), ordered)
    if kept is None:
        return None, "dispute-shape"
    return kept, None


def _checks(value: object, ordered: bool):
    if type(value) is not list or len(value) > MAX_ROWS:
        return None, "dispute-shape"
    for item in value:
        if type(item) is not str or not _text_ok(item, 64):
            return None, "dispute-shape"
        if item not in CHECK_CLAIMS:
            return None, "unknown-check"
    kept = _sorted_unique(list(value), ordered)
    if kept is None:
        return None, "dispute-shape"
    return kept, None


def _rows(value: object, hashes: list[str], ordered: bool):
    if type(value) is not list or len(value) != len(hashes):
        return None, "dispute-shape"
    out = []
    for item in value:
        if type(item) is not dict:
            return None, "dispute-shape"
        digest = item.get("receiptHash")
        if type(digest) is not str:
            return None, "dispute-shape"
        if HASH.fullmatch(digest) is None:
            return None, "malformed-receipt-hash"
        names, code = _names(item.get("claims"), ordered)
        if code:
            return None, code
        out.append((digest, tuple(names)))
    ordered_rows = sorted(out)
    if any(ordered_rows[i][0] == ordered_rows[i - 1][0] for i in range(1, len(ordered_rows))):
        return None, "dispute-shape"
    if ordered and out != ordered_rows:
        return None, "dispute-shape"
    seen = {row[0] for row in ordered_rows}
    if any(digest not in seen for digest in hashes):
        return None, "dispute-shape"
    return out, None


def _pack_opening(ident, hashes, opener, parties, rows, checks):
    return (ident, tuple(hashes), opener, tuple(parties), tuple(rows), tuple(checks))


def _normalize_opening(value: object, ordered: bool, allow_empty: bool = False):
    if type(value) is not dict:
        return None, "dispute-shape"
    ident, code = _dispute_id(value.get("disputeId"), allow_empty)
    if code:
        return None, code
    hashes, code = _hash_list(value.get("receiptHashes"), ordered)
    if code:
        return None, code
    opener = value.get("opener")
    if type(opener) is not str or HASH.fullmatch(opener) is None:
        return None, "malformed-thumbprint"
    parties, code = _thumbs(value.get("parties"), True, ordered)
    if code:
        return None, code
    rows, code = _rows(value.get("claims"), hashes, ordered)
    if code:
        return None, code
    checks, code = _checks(value.get("checks"), ordered)
    if code:
        return None, code
    return _pack_opening(ident, hashes, opener, parties, rows, checks), None


def _normalize_disclosure(value: object, ordered: bool, allow_empty: bool):
    if type(value) is not dict:
        return None, "dispute-shape"
    ident, code = _dispute_id(value.get("disputeId"), allow_empty)
    if code:
        return None, code
    recipient = value.get("recipient")
    if type(recipient) is not str or HASH.fullmatch(recipient) is None:
        return None, "malformed-thumbprint"
    hashes, code = _hash_list(value.get("receiptHashes"), ordered)
    if code:
        return None, code
    rows, code = _rows(value.get("claims"), hashes, ordered)
    if code:
        return None, code
    created = _uint(value.get("createdMs"))
    until = _uint(value.get("retentionUntilMs"))
    opening_hash = value.get("openingHash")
    if created is None or until is None or type(opening_hash) is not str or HASH.fullmatch(opening_hash) is None:
        return None, "dispute-shape"
    return (ident, recipient, tuple(hashes), tuple(rows), created, until, opening_hash), None


def _normalize_retention(value: object, ordered: bool):
    if type(value) is not dict:
        return None, "dispute-shape"
    thumb = value.get("thumbprint")
    if type(thumb) is not str or HASH.fullmatch(thumb) is None:
        return None, "malformed-thumbprint"
    ident, code = _dispute_id(value.get("disputeId"), False)
    if code:
        return None, code
    names, code = _names(value.get("claims"), ordered)
    if code:
        return None, code
    until = _uint(value.get("retentionUntilMs"))
    if until is None:
        return None, "dispute-shape"
    checks, code = _checks(value.get("checks"), ordered)
    if code:
        return None, code
    digest = value.get("disclosureHash")
    if type(digest) is not str or HASH.fullmatch(digest) is None:
        return None, "dispute-shape"
    return (thumb, ident, tuple(names), until, tuple(checks), digest), None


def _exact(decoded: CborMap, labels) -> bool:
    keys = [key for key, _ in decoded.pairs]
    return len(keys) == len(labels) and set(keys) == set(labels)


def _text_list(value: object):
    if not isinstance(value, list) or any(type(item) is not str for item in value):
        return None
    return list(value)


def _row_list(value: object):
    if not isinstance(value, list):
        return None
    rows = []
    for item in value:
        if not isinstance(item, list) or len(item) != 2 or type(item[0]) is not str:
            return None
        names = _text_list(item[1])
        if names is None:
            return None
        rows.append({"receiptHash": item[0], "claims": names})
    return rows


def _map(payload: bytes):
    try:
        decoded = decode(payload)
    except Refusal:
        return None
    if not isinstance(decoded, CborMap):
        return None
    return decoded


def _opening_payload(payload: bytes):
    decoded = _map(payload)
    if decoded is None:
        return None, "dispute-shape"
    ident = decoded.get(OPENING_LABELS[0])
    if type(ident) is not str or ident == "":
        return None, "missing-dispute-id"
    if not _exact(decoded, OPENING_LABELS):
        return None, "dispute-shape"
    hashes = _text_list(decoded.get(OPENING_LABELS[1]))
    opener = decoded.get(OPENING_LABELS[2])
    parties = _text_list(decoded.get(OPENING_LABELS[3]))
    rows = _row_list(decoded.get(OPENING_LABELS[4]))
    checks = _text_list(decoded.get(OPENING_LABELS[5]))
    if hashes is None or parties is None or rows is None or checks is None or type(opener) is not str:
        return None, "dispute-shape"
    return _normalize_opening(
        {"disputeId": ident, "receiptHashes": hashes, "opener": opener, "parties": parties, "claims": rows, "checks": checks},
        True,
    )


def _disclosure_payload(payload: bytes, allow_empty: bool):
    decoded = _map(payload)
    if decoded is None:
        return None, "dispute-shape"
    ident = decoded.get(DISCLOSURE_LABELS[0])
    if type(ident) is not str:
        return None, "missing-dispute-id"
    if ident == "" and not allow_empty:
        return None, "missing-dispute-id"
    if not _exact(decoded, DISCLOSURE_LABELS):
        return None, "dispute-shape"
    recipient = decoded.get(DISCLOSURE_LABELS[1])
    hashes = _text_list(decoded.get(DISCLOSURE_LABELS[2]))
    rows = _row_list(decoded.get(DISCLOSURE_LABELS[3]))
    created = decoded.get(DISCLOSURE_LABELS[4])
    until = decoded.get(DISCLOSURE_LABELS[5])
    opening_hash = decoded.get(DISCLOSURE_LABELS[6])
    if hashes is None or rows is None or type(recipient) is not str or type(opening_hash) is not str:
        return None, "dispute-shape"
    if type(created) is not int or type(until) is not int:
        return None, "dispute-shape"
    return _normalize_disclosure(
        {
            "disputeId": ident,
            "recipient": recipient,
            "receiptHashes": hashes,
            "claims": rows,
            "createdMs": created,
            "retentionUntilMs": until,
            "openingHash": opening_hash,
        },
        True,
        allow_empty,
    )


def _retention_payload(payload: bytes):
    decoded = _map(payload)
    if decoded is None:
        return None, "dispute-shape"
    ident = decoded.get(RETENTION_LABELS[1])
    if type(ident) is not str or ident == "":
        return None, "retention-dispute-mismatch"
    if not _exact(decoded, RETENTION_LABELS):
        return None, "dispute-shape"
    thumb = decoded.get(RETENTION_LABELS[0])
    names = _text_list(decoded.get(RETENTION_LABELS[2]))
    until = decoded.get(RETENTION_LABELS[3])
    checks = _text_list(decoded.get(RETENTION_LABELS[4]))
    digest = decoded.get(RETENTION_LABELS[5])
    if names is None or checks is None or type(thumb) is not str or type(digest) is not str or type(until) is not int:
        return None, "dispute-shape"
    return _normalize_retention(
        {
            "thumbprint": thumb,
            "disputeId": ident,
            "claims": names,
            "retentionUntilMs": until,
            "checks": checks,
            "disclosureHash": digest,
        },
        True,
    )


def _opening(opening: object, pins: object, held_receipt_hashes: object) -> _Opening:
    roots = _roots(pins)
    held = _held_list(held_receipt_hashes)
    if roots is None or held is None or type(opening) is not dict:
        return _Opening(False, "dispute-shape")
    cose = opening.get("coseHex")
    claims = opening.get("claims")
    if type(cose) is not str or type(claims) is not dict:
        return _Opening(False, "dispute-shape")
    opened = _read_classic(cose, CTY_OPENING, "dispute-shape", named=True)
    if isinstance(opened, str):
        return _Opening(False, opened)
    signed, code = _opening_payload(opened.payload)
    if code:
        return _Opening(False, code)
    presented, _ = _normalize_opening(claims, True)
    if presented != signed:
        return _Opening(False, "dispute-shape")
    signer = None
    for group in roots:
        for pem in group:
            if _classic_ok(opened, pem, CTY_OPENING):
                signer = pem
                break
        if signer is not None:
            break
    if signer is None:
        return _Opening(False, "unpinned-signer")
    thumb = _thumb(signer)
    if thumb is None:
        return _Opening(False, "dispute-shape")
    if thumb != signed[2]:
        return _Opening(False, "opener-mismatch")
    held_set = set(held)
    for digest in signed[1]:
        if digest not in held_set:
            return _Opening(False, "receipt-unheld")
    return _Opening(True, claims=signed, digest=hashlib.sha256(hex_bytes(cose, units=utf16_units)).hexdigest())


def _allowed(opening, roots) -> set[str]:
    allowed = set(opening[3])
    allowed.add(opening[2])
    for pem in roots[2]:
        thumb = _thumb(pem)
        if thumb is not None:
            allowed.add(thumb)
    return allowed


def _disclosure(record: object, opening: object, policy: object, pins: object, held_receipt_hashes: object) -> _Disclosure:
    # The shape is read first, as the reference reads it: the three members,
    # `hybrid` 1, a string `pqCoseHex`, and the receipt body. `claims` may be an
    # object or an array at this stage. Only then is an extra wrapper member
    # refused, before the hybrid check.
    if type(record) is not dict or not all(name in record for name in ("hybrid", "receipt", "pqCoseHex")):
        return _Disclosure(False, "dispute-shape")
    if not _is_one(record["hybrid"]) or type(record["pqCoseHex"]) is not str:
        return _Disclosure(False, "dispute-shape")
    receipt = record["receipt"]
    if type(receipt) is not dict or type(receipt.get("claims")) not in (dict, list):
        return _Disclosure(False, "dispute-shape")
    if any(type(receipt.get(name)) is not str for name in ("coseHex", "publicKeyPem", "signature")):
        return _Disclosure(False, "dispute-shape")
    if receipt.get("encoding") != "cose":
        return _Disclosure(False, "dispute-shape")
    if set(record) - {"hybrid", "receipt", "pqCoseHex"}:
        return _Disclosure(False, "pq-suite-mismatch")
    pairs = _policy(policy)
    if pairs is None:
        return _Disclosure(False, "hybrid-policy-invalid")
    pq_hex = record["pqCoseHex"]
    if pq_hex == "":
        return _Disclosure(False, "pq-signature-missing")
    if utf16_units(pq_hex) > HEX_MAX:
        return _Disclosure(False, "pq-signature-bad")
    if utf16_units(receipt["coseHex"]) > HEX_MAX:
        return _Disclosure(False, "pq-suite-mismatch")
    opened = _read_classic(receipt["coseHex"], None, "pq-suite-mismatch")
    if isinstance(opened, str):
        return _Disclosure(False, opened)
    suite = _pq_suite(hex_bytes(receipt["coseHex"], units=utf16_units), opened, pq_hex, CTY_DISCLOSURE)
    if isinstance(suite, str):
        return _Disclosure(False, suite)
    signed, code = _disclosure_payload(opened.payload, True)
    if code:
        return _Disclosure(False, "pq-suite-mismatch")
    presented, _ = _normalize_disclosure(receipt["claims"], True, True)
    if presented != signed:
        return _Disclosure(False, "pq-suite-mismatch")
    chosen = _pq_chosen(opened, suite, pairs)
    if isinstance(chosen, str):
        return _Disclosure(False, chosen)
    if not _classic_der_ok(opened, chosen[0], CTY_DISCLOSURE):
        return _Disclosure(False, "classic-signature-bad")
    bad = _pq_signature(suite, chosen[1])
    if bad:
        return _Disclosure(False, bad)
    if signed[0] == "":
        return _Disclosure(False, "missing-dispute-id")
    verified = _opening(opening, pins, held_receipt_hashes)
    if not verified.ok or not _same_hash(signed[6], verified.digest):
        return _Disclosure(False, "opening-unverified")
    if signed[0] != verified.claims[0]:
        return _Disclosure(False, "dispute-id-mismatch")
    roots = _roots(pins)
    if roots is None or signed[1] not in _allowed(verified.claims, roots):
        return _Disclosure(False, "recipient-not-party")
    requested = {row[0]: set(row[1]) for row in verified.claims[4]}
    opened_hashes = set(verified.claims[1])
    held = _held_list(held_receipt_hashes)
    if held is None:
        return _Disclosure(False, "dispute-shape")
    held_set = set(held)
    for row in signed[3]:
        if row[0] not in opened_hashes or row[0] not in held_set:
            return _Disclosure(False, "receipt-unheld")
        asked = requested.get(row[0], set())
        for name in row[1]:
            refusal = claim_refusal(name, asked, verified.claims[5])
            if refusal:
                return _Disclosure(False, refusal)
    cose = hex_bytes(receipt["coseHex"], units=utf16_units)
    return _Disclosure(True, claims=signed, opening=verified.claims, cose=cose, digest=hashlib.sha256(cose).hexdigest())


def _retention(statement: object, bound: _Disclosure) -> _Retention:
    if type(statement) is not dict:
        return _Retention(False, "dispute-shape")
    cose_hex = statement.get("coseHex")
    pem = statement.get("publicKeyPem")
    claims = statement.get("claims")
    if type(cose_hex) is not str or type(pem) is not str or type(claims) is not dict or bound.cose is None:
        return _Retention(False, "dispute-shape")
    opened = _read_classic(bound.cose.hex(), CTY_DISCLOSURE, "dispute-shape")
    if isinstance(opened, str):
        return _Retention(False, opened)
    derived, code = _disclosure_payload(opened.payload, False)
    if code or derived is None:
        return _Retention(False, "dispute-shape")
    digest = hashlib.sha256(bound.cose).hexdigest()
    if not _same_hash(digest, bound.digest):
        return _Retention(False, "retention-record-hash")
    if derived != bound.claims:
        return _Retention(False, "dispute-shape")
    ret = _read_classic(cose_hex, CTY_RETENTION, "dispute-shape", named=True)
    if isinstance(ret, str):
        return _Retention(False, ret)
    decoded, code = _retention_payload(ret.payload)
    if code:
        return _Retention(False, code)
    presented, _ = _normalize_retention(claims, True)
    if presented != decoded:
        return _Retention(False, "dispute-shape")
    if decoded[1] != derived[0]:
        return _Retention(False, "retention-dispute-mismatch")
    if decoded[0] != derived[1]:
        return _Retention(False, "retention-thumbprint-mismatch")
    if not _classic_ok(ret, pem, CTY_RETENTION):
        return _Retention(False, "retention-signature")
    thumb = _thumb(pem)
    if thumb != decoded[0]:
        return _Retention(False, "retention-thumbprint-mismatch")
    if not _same_hash(decoded[5], digest):
        return _Retention(False, "retention-record-hash")
    if decoded[3] > derived[5]:
        return _Retention(False, "retention-until-exceeded", decoded)
    disclosed = set()
    for row in derived[3]:
        disclosed.update(row[1])
    for name in decoded[2]:
        if name not in disclosed:
            return _Retention(False, "retention-claim-undisclosed", decoded)
    return _Retention(True, claims=decoded)


def _dispute(opening, disclosure, pins, held, policy, retention) -> Report:
    disclosed = _disclosure(disclosure, opening, policy, pins, held)
    if not disclosed.ok:
        return _refused(disclosed.code or "dispute-shape")
    if retention is _MISSING:
        return Report(True, "conditional", None, [], ["recipient-retention-unstated"])
    stated = _retention(retention, disclosed)
    if not stated.ok and (stated.code not in _BOUND or stated.claims is None):
        return _refused(stated.code or "dispute-shape")
    if stated.claims is None or disclosed.opening is None:
        return _refused("dispute-shape")
    readable = claims_read_by(disclosed.opening[5])
    findings = ["recipient-claims-exceed-check" for name in stated.claims[2] if name not in readable]
    if findings:
        return Report(False, "unconditional", None, findings, [])
    if not stated.ok:
        return _refused(stated.code or "dispute-shape")
    opened = set(disclosed.opening[5])
    for check in stated.claims[4]:
        if check not in opened:
            return _refused("retention-check-not-opened")
    return Report(True, "unconditional", None, [], [])
