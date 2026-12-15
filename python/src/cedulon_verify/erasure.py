"""An erasure record: which claims of which receipts an issuer destroyed, and when.

The record is a hybrid COSE_Sign1 in the receipt slot. Its content type is
``application/cedulon-erasure-record``. The carried public key and the outer
signature text are not the trust decision: the classic half must verify under
a pinned issuer root, ``signer`` must be that root's SPKI thumbprint, and the
ML-DSA-87 half must match a configured pair.

Check order: shape, classic COSE, signed and presented claims, classic pin,
SPKI thumbprint, then the hybrid pair and the PQ half. A refusal is a code.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

from . import public_value
from .cbor import CborMap, Refusal, decode, encode
from .cose import Sign1, hex_bytes, spki_der, utf16_units, verify_sign1

CTY = "application/cedulon-erasure-record"
LABELS = (-70901, -70902, -70903, -70904, -70905)
ERASABLE = frozenset({"amount", "currency", "payee", "payer", "x402PaymentRef"})
BASES = frozenset({"retention-ended", "subject-request"})
CLAIM_KEYS = frozenset({"receiptHashes", "claims", "erasedAtMs", "basis", "signer"})
ROW_KEYS = frozenset({"receiptHash", "claims"})
RECEIPT_KEYS = frozenset({"claims", "coseHex", "publicKeyPem", "encoding", "signature"})
POLICY_KEYS = frozenset({"mode", "issuerId", "receiptPairs", "checkpointPairs"})
PAIR_KEYS = frozenset({"ed25519Spki", "mlDsa87Spki"})
HASH = re.compile(r"[0-9a-f]{64}")
HEX_MAX = 131072
MAX_ROWS = 256
MAX_NAMES = 32
MAX_SAFE = 2**53 - 1
PQ_SIG_LEN = 4627


@dataclass
class ErasureResult:
    ok: bool
    code: str | None = None


def _no(code: str) -> ErasureResult:
    return ErasureResult(False, code)


def verify(record: object, issuer_pins: object, hybrid_policy: object) -> ErasureResult:
    """Verify an erasure record under the pinned issuer roots and hybrid policy."""
    try:
        return _verify(record, issuer_pins, hybrid_policy)
    except (Refusal, ValueError, TypeError):
        return _no("erasure-shape")


def _verify(record: object, issuer_pins: object, hybrid_policy: object) -> ErasureResult:
    snap = _snapshot(record)
    if snap is None:
        return _no("erasure-shape")
    receipt, pq_hex = snap
    pins = _copy_pins(issuer_pins)
    if pins is None:
        return _no("erasure-shape")
    opened = _read_classic(receipt["coseHex"])
    if isinstance(opened, str):
        return _no(opened)
    decoded = _from_payload(opened.payload)
    if isinstance(decoded, str):
        return _no(decoded)
    presented = _normalize(receipt["claims"], True)
    if presented is None or not _same(presented, decoded):
        return _no("erasure-shape")
    signer = next((pem for pem in pins if _classic_ok(opened, pem)), None)
    if signer is None:
        return _no("unpinned-signer")
    try:
        thumb = hashlib.sha256(spki_der(signer)).hexdigest()
    except ValueError:
        return _no("erasure-shape")
    if thumb != decoded["signer"]:
        return _no("signer-mismatch")
    pairs = _policy(hybrid_policy)
    if pairs is None:
        return _no("hybrid-policy-invalid")
    code = _pq(hex_bytes(receipt["coseHex"], units=utf16_units), opened, pq_hex, pairs)
    return ErasureResult(True) if code is None else _no(code)


def _snapshot(record: object):
    if type(record) is not dict or set(record) - {"hybrid", "receipt", "pqCoseHex"}:
        return None
    if "hybrid" not in record or "receipt" not in record or not _is_one(record["hybrid"]):
        return None
    if "pqCoseHex" in record and type(record["pqCoseHex"]) is not str:
        return None
    pq = record["pqCoseHex"] if type(record.get("pqCoseHex")) is str else ""
    receipt = record["receipt"]
    if type(receipt) is not dict or set(receipt) != RECEIPT_KEYS:
        return None
    if type(receipt["claims"]) is not dict:
        return None
    if any(type(receipt[name]) is not str for name in ("coseHex", "publicKeyPem", "signature")):
        return None
    if receipt["encoding"] != "cose":
        return None
    return receipt, pq


def _is_one(value: object) -> bool:
    if type(value) is int:
        return value == 1
    return type(value) is float and value == 1.0


def _copy_pins(value: object):
    if type(value) is str:
        return [value]
    if type(value) is not list or any(type(item) is not str for item in value):
        return None
    return list(value)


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


def _strings(value: object, low: int, high: int):
    if type(value) is not list or not low <= len(value) <= high:
        return None
    if any(type(item) is not str for item in value):
        return None
    return list(value)


def _hashes(value: object, ordered: bool):
    raw = _strings(value, 1, MAX_ROWS)
    if raw is None or any(HASH.fullmatch(item) is None for item in raw):
        return None
    ordered_rows = sorted(raw)
    if any(ordered_rows[i] == ordered_rows[i - 1] for i in range(1, len(ordered_rows))):
        return None
    if ordered and raw != ordered_rows:
        return None
    return raw if ordered else ordered_rows


def _names(value: object, ordered: bool):
    raw = _strings(value, 1, MAX_NAMES)
    if raw is None or any(item not in ERASABLE for item in raw):
        return None
    ordered_rows = sorted(raw)
    if any(ordered_rows[i] == ordered_rows[i - 1] for i in range(1, len(ordered_rows))):
        return None
    if ordered and raw != ordered_rows:
        return None
    return raw if ordered else ordered_rows


def _rows(value: object, receipt_hashes: list, ordered: bool):
    if type(value) is not list or len(value) != len(receipt_hashes):
        return None
    out = []
    for item in value:
        if type(item) is not dict or set(item) != ROW_KEYS:
            return None
        digest = item["receiptHash"]
        if type(digest) is not str or HASH.fullmatch(digest) is None:
            return None
        names = _names(item["claims"], ordered)
        if names is None:
            return None
        out.append((digest, names))
    ordered_rows = sorted(out, key=lambda row: row[0])
    if any(ordered_rows[i][0] == ordered_rows[i - 1][0] for i in range(1, len(ordered_rows))):
        return None
    if ordered and any(out[i] != ordered_rows[i] for i in range(len(out))):
        return None
    seen = {row[0] for row in ordered_rows}
    if any(digest not in seen for digest in receipt_hashes):
        return None
    return out if ordered else ordered_rows


def _normalize(value: object, ordered: bool):
    if type(value) is not dict or set(value) != CLAIM_KEYS:
        return None
    receipt_hashes = _hashes(value["receiptHashes"], ordered)
    if receipt_hashes is None:
        return None
    rows = _rows(value["claims"], receipt_hashes, ordered)
    if rows is None:
        return None
    erased_at = _uint(value["erasedAtMs"])
    basis = value["basis"]
    signer = value["signer"]
    if erased_at is None or type(basis) is not str or basis not in BASES:
        return None
    if type(signer) is not str or HASH.fullmatch(signer) is None:
        return None
    return {
        "receiptHashes": receipt_hashes,
        "claims": rows,
        "erasedAtMs": erased_at,
        "basis": basis,
        "signer": signer,
    }


def _same(left: dict, right: dict) -> bool:
    if left["erasedAtMs"] != right["erasedAtMs"] or left["basis"] != right["basis"] or left["signer"] != right["signer"]:
        return False
    if left["receiptHashes"] != right["receiptHashes"] or len(left["claims"]) != len(right["claims"]):
        return False
    return all(a == b for a, b in zip(left["claims"], right["claims"]))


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


def _from_payload(payload: bytes):
    try:
        decoded = decode(payload)
    except Refusal as refusal:
        return "cbor-too-large" if refusal.name == "cbor-too-large" else "erasure-shape"
    if not isinstance(decoded, CborMap):
        return "erasure-shape"
    keys = [key for key, _ in decoded.pairs]
    if len(keys) != len(LABELS) or set(keys) != set(LABELS):
        return "erasure-shape"
    receipt_hashes = _text_list(decoded.get(LABELS[0]))
    rows = _row_list(decoded.get(LABELS[1]))
    erased_at = decoded.get(LABELS[2])
    basis = decoded.get(LABELS[3])
    signer = decoded.get(LABELS[4])
    if receipt_hashes is None or rows is None or type(basis) is not str or type(signer) is not str:
        return "erasure-shape"
    if type(erased_at) is not int:
        return "erasure-shape"
    normalized = _normalize(
        {
            "receiptHashes": receipt_hashes,
            "claims": rows,
            "erasedAtMs": erased_at,
            "basis": basis,
            "signer": signer,
        },
        True,
    )
    return normalized if normalized is not None else "erasure-shape"


def _crit(header: CborMap) -> bool:
    if not header.has(2):
        return True
    crit = header.get(2)
    if not isinstance(crit, list) or not crit:
        return False
    seen = set()
    for label in crit:
        if type(label) is not int or label not in (1, 3, 4) or label in seen or not header.has(label):
            return False
        seen.add(label)
    return True


def _open(octets: bytes) -> Sign1:
    outer = decode(octets)
    if not isinstance(outer, list):
        raise Refusal("cbor-not-array")
    if len(outer) != 4:
        raise Refusal("cose-sign1-length")
    protected, unprotected, payload, signature = outer
    if not all(isinstance(item, bytes) for item in (protected, payload, signature)):
        raise Refusal("cose-sign1-types")
    if not isinstance(unprotected, CborMap) or unprotected.pairs:
        raise Refusal("cose-sign1-unprotected")
    header = decode(protected)
    if not isinstance(header, CborMap):
        raise Refusal("cose-protected-header")
    if type(header.get(1)) is not int or not isinstance(header.get(3), str) or not isinstance(header.get(4), bytes):
        raise Refusal("cose-protected-header")
    if not _crit(header):
        raise Refusal("cose-protected-header")
    return Sign1(protected, header, payload, signature)


def _hex_half(text: str) -> bytes:
    """One hex half of an erasure or dispute record, read as the reference reads it.

    Its length in UTF-16 code units against the bound (``hex-too-long``), then
    the odd check and the digits.
    """
    if utf16_units(text) > HEX_MAX:
        raise Refusal("hex-too-long")
    return hex_bytes(text, units=utf16_units)


def _read_classic(cose_hex: object, content_type: str | None = CTY, shape: str = "erasure-shape", *, named: bool = False):
    if type(cose_hex) is not str:
        return shape
    try:
        opened = _open(_hex_half(cose_hex))
    except Refusal as refusal:
        if refusal.name == "hex-too-long":
            return "cbor-too-large"
        if named or refusal.name == "cbor-too-large":
            return refusal.name
        return shape
    if content_type is not None and opened.header.get(3) != content_type:
        return shape
    return opened


def _classic_ok(msg: Sign1, pem: str, content_type: str = CTY) -> bool:
    if type(msg.header.get(1)) is not int or msg.header.get(1) != -19:
        return False
    return verify_sign1(msg, pem, content_type)


def _classic_der_ok(msg: Sign1, der: bytes, content_type: str) -> bool:
    body = base64.b64encode(der).decode("ascii")
    pem = f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n"
    return _classic_ok(msg, pem, content_type)


def _issuer_ok(value: object) -> bool:
    # UTF-16 code units, the same length and per-unit check as the reference.
    if type(value) is not str:
        return False
    units = []
    for char in value:
        code = ord(char)
        if code > 0xFFFF:
            code -= 0x10000
            units.append(0xD800 + (code >> 10))
            units.append(0xDC00 + (code & 0x3FF))
        else:
            units.append(code)
    if not 1 <= len(units) <= 256:
        return False
    return all(unit >= 0x20 and unit != 0x7F for unit in units)


def _role(value: object, kids: tuple[dict, dict]):
    if type(value) is not list or not 1 <= len(value) <= 32:
        return None
    out = []
    for entry in value:
        if type(entry) is not dict or set(entry) != PAIR_KEYS:
            return None
        ed_text, pq_text = entry["ed25519Spki"], entry["mlDsa87Spki"]
        if type(ed_text) is not str or type(pq_text) is not str:
            return None
        try:
            ed = public_value.spki_der(ed_text)
            pq = public_value.spki_der(pq_text)
        except ValueError:
            return None
        if not public_value.canonical_spki(ed, "ed25519") or not public_value.canonical_spki(pq, "ml-dsa-87"):
            return None
        for seen, der in zip(kids, (ed, pq)):
            kid = hashlib.sha256(der).digest()[:8]
            if seen.setdefault(kid, der) != der:
                return None
        out.append((ed, pq))
    return out


def _policy(policy: object):
    if type(policy) is not dict or set(policy) != POLICY_KEYS:
        return None
    if policy.get("mode") != "hybrid" or not _issuer_ok(policy.get("issuerId")):
        return None
    kids: tuple[dict, dict] = ({}, {})
    receipt = _role(policy["receiptPairs"], kids)
    if receipt is None or _role(policy["checkpointPairs"], kids) is None:
        return None
    return receipt


def _labels(header: CborMap, pq: bool) -> bool:
    saw_pair = False
    for key, _ in header.pairs:
        if type(key) is int and key in (1, 2, 3, 4):
            continue
        if type(key) is str and key == "cedulon-pair":
            if not pq:
                return False
            saw_pair = True
            continue
        return False
    return saw_pair if pq else True


def _matching_pair(classic: Sign1, pq: Sign1, pairs: list):
    classic_kid = classic.header.get(4)
    pq_kid = pq.header.get(4)
    for item in pairs:
        if hashlib.sha256(item[0]).digest()[:8] == classic_kid and hashlib.sha256(item[1]).digest()[:8] == pq_kid:
            return item
    return None


def _pq_suite(classic_bytes: bytes, classic: Sign1, pq_hex: str, content_type: str = CTY):
    """Open the PQ half and check the hybrid profile through the pair binding. A match is the PQ message."""
    if pq_hex == "":
        return "pq-signature-missing"
    try:
        opened = _open(_hex_half(pq_hex))
    except Refusal:
        return "pq-signature-bad"
    if not _labels(classic.header, False) or not _labels(opened.header, True):
        return "pq-suite-mismatch"
    if classic.header.get(1) != -19 or opened.header.get(1) != -50:
        return "pq-suite-mismatch"
    if classic.header.get(3) != content_type or opened.header.get(3) != content_type:
        return "pq-suite-mismatch"
    if opened.payload != classic.payload:
        return "pq-suite-mismatch"
    pair = opened.header.get("cedulon-pair")
    expected = [1, [-19, -50], hashlib.sha384(classic_bytes).digest()]
    if not isinstance(pair, list) or encode(pair) != encode(expected):
        return "pq-suite-mismatch"
    return opened


def _pq_chosen(classic: Sign1, opened: Sign1, pairs: list):
    """The configured pair named by the two kids, or a refusal code."""
    chosen = _matching_pair(classic, opened, pairs)
    if chosen is None:
        return "issuer-key-mismatch"
    if len(opened.signature) != PQ_SIG_LEN:
        return "pq-signature-bad"
    return chosen


def _pq_profile(classic_bytes: bytes, classic: Sign1, pq_hex: str, pairs: list, content_type: str = CTY):
    """The hybrid profile, or a refusal code. A match is the PQ message and the configured pair."""
    opened = _pq_suite(classic_bytes, classic, pq_hex, content_type)
    if isinstance(opened, str):
        return opened
    chosen = _pq_chosen(classic, opened, pairs)
    if isinstance(chosen, str):
        return chosen
    return opened, chosen


def _pq_signature(opened: Sign1, pq_der: bytes) -> str | None:
    try:
        key = serialization.load_der_public_key(pq_der)
        if not isinstance(key, MLDSA87PublicKey):
            raise ValueError("not ML-DSA-87")
        key.verify(opened.signature, encode(["Signature1", opened.protected, b"", opened.payload]))
    except (InvalidSignature, ValueError):
        return "pq-signature-bad"
    return None


def _pq(classic_bytes: bytes, classic: Sign1, pq_hex: str, pairs: list, content_type: str = CTY) -> str | None:
    profile = _pq_profile(classic_bytes, classic, pq_hex, pairs, content_type)
    if isinstance(profile, str):
        return profile
    opened, chosen = profile
    return _pq_signature(opened, chosen[1])
