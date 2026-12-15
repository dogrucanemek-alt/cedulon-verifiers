"""Hybrid records: openings, retention, extracts, manifests, decisions, inclusion,
countersignatures, blinded holder presentations, and dispute reports.

Trust is the caller's pins. A refusal keeps the reference code and detail,
including an empty detail. This module does not change the strict CBOR decoder.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

from . import public_value
from .cbor import (
    MAX_DEPTH,
    MAX_INPUT,
    MAX_ITEMS,
    MAX_SAFE,
    MAX_STRING,
    CborMap,
    Refusal,
    _argument,
    _need,
    decode,
    encode,
)
from .cose import utf16_units
from .dispute import (
    Report,
    _disclosure_payload,
    _normalize_disclosure,
    _normalize_opening,
    _normalize_retention,
    _opening_payload,
    _retention_payload,
    _thumb,
    claim_refusal,
    claims_read_by,
)

CTY_BLINDED = "application/cedulon-receipt+sd-cwt"
CTY_KBT = "application/kb+cwt"
CTY_MANIFEST = "application/cedulon-manifest+cbor"
CTY_INCLUSION = "application/cedulon-inclusion+cbor"
CTY_DECISION = "application/cedulon-decision-record+cbor"
CTY_COUNTER = "application/cedulon-countersign+cbor"
CTY_RAIL = "application/cedulon-rail-extract+json"
CTY_EFFECT = "application/cedulon-effect-extract+json"
CTY_OPENING = "application/cedulon-dispute-opening"
CTY_DISCLOSURE = "application/cedulon-disclosure-record"
CTY_RETENTION = "application/cedulon-recipient-retention"
PAIR_LABEL = "cedulon-pair"
HEX_MAX = 131072
PAIRS_MAX = 32
SD_CWT_TYP = 293
KBT_TYP = 294
SD_ALG = -16
HDR_TYP = 16
HDR_KCWT = 13
HDR_SD_ALG = 170
HDR_SD_CLAIMS = 17
RFC9162 = "rfc9162-sha256"
HASH = re.compile(r"^[0-9a-f]{64}$")
AMOUNT = re.compile(r"^(0|[1-9][0-9]*)$")
BOUND = frozenset({"retention-until-exceeded", "retention-claim-undisclosed"})
TRUST = frozenset({"policy", "receiptPairs", "checkpointPairs", "ed25519Spki", "mlDsa87Spki"})
MANIFEST_MEMBERS = frozenset({"body", "signature", "publicKeyPem", "encoding", "coseHex"})
DECISION_MEMBERS = frozenset({"claims", "publicKeyPem", "encoding", "coseHex"})
DECISION_NAMES = (
    "decider", "subject", "requestHash", "policyHash", "inputsHash", "decision", "reasonCode",
    "ref", "effectHash", "timestampMs", "nonce", "prevRecordHash", "effectClass",
)
REDACTABLE = {-70001, -70002, -70003, -70004, -70008}


class Simple:
    """A CBOR simple value other than false, true and null. Not an integer."""

    def __init__(self, value: int):
        self.value = value

    def __eq__(self, other):
        return isinstance(other, Simple) and self.value == other.value

    def __hash__(self):
        return hash(("simple", self.value))


@dataclass
class Outcome:
    ok: bool = False
    code: str = ""
    detail: str = ""
    report: Report | None = None

    @property
    def has_report(self) -> bool:
        return self.report is not None


def _ok() -> Outcome:
    return Outcome(True, "", "")


def _no(code: str, detail: str) -> Outcome:
    return Outcome(False, code, detail)


def _blank(code: str) -> Outcome:
    return _no(code, "")


def verify_hybrid_record(kind: str, evidence: dict, caller: dict, pins: dict) -> Outcome:
    """Check one hybrid-records case. `pins` maps a pin name to its PEM pair."""
    named = {
        name: (item["ed25519SpkiPem"], item["mlDsa87SpkiPem"])
        for name, item in pins.items()
    }
    if kind == "dispute-opening":
        groups, _, res = _roots(caller.get("roots"), named)
        if res is not None:
            return res
        held = _strings(caller.get("heldReceiptHashes"))
        if held is None:
            return _blank("dispute-shape")
        opening = evidence.get("opening")
        if not isinstance(opening, dict):
            return _no("pq-suite-mismatch", "wrapper-type")
        return _opening(opening, groups, held)
    if kind == "recipient-retention":
        policy, res = _policy(caller.get("recipientPolicy"), named)
        if res is not None:
            return res
        statement, disclosure = evidence.get("statement"), evidence.get("disclosure")
        if not isinstance(statement, dict) or not isinstance(disclosure, dict):
            return _blank("dispute-shape")
        return _retention(statement, disclosure, policy)
    if kind == "rail-extract":
        return _extract(evidence.get("extract"), caller.get("policy"), named, CTY_RAIL, True)
    if kind == "effect-extract":
        return _extract(evidence.get("extract"), caller.get("policy"), named, CTY_EFFECT, False)
    if kind == "manifest":
        return _wrapped(evidence.get("manifest"), caller.get("policy"), named, CTY_MANIFEST, MANIFEST_MEMBERS, _manifest_claims)
    if kind == "decision-record":
        return _wrapped(evidence.get("record"), caller.get("policy"), named, CTY_DECISION, DECISION_MEMBERS, _decision_claims)
    if kind == "inclusion":
        return _sibling(evidence.get("receipt"), caller.get("policy"), named, _INCLUSION, CTY_INCLUSION, _inclusion_classic)
    if kind == "countersign":
        return _sibling(evidence.get("receipt"), caller.get("policy"), named, _COUNTER, CTY_COUNTER, _counter_classic)
    if kind == "blinded-holder":
        policy, res = _policy(caller.get("policy"), named)
        if res is not None:
            return res
        presentation = evidence.get("presentation")
        if not isinstance(presentation, dict):
            return _no("pq-suite-mismatch", "presented-object")
        aud = caller.get("aud")
        return _holder(presentation, policy, aud if isinstance(aud, str) else "")
    if kind == "dispute":
        return Outcome(report=_dispute(evidence, caller, named))
    return _blank("dispute-shape")


def _strings(value):
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        return None
    return list(value)


def _is_one(value) -> bool:
    if isinstance(value, bool):
        return False
    if type(value) is int:
        return value == 1
    if type(value) is float:
        return value == 1.0 and math.isfinite(value)
    return False


def _is_number(value) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def _safe_int(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float):
        if not math.isfinite(value) or value != math.trunc(value) or abs(value) > MAX_SAFE:
            return None
        return int(value)
    if abs(value) > MAX_SAFE:
        return None
    return int(value)


def _kid(der: bytes) -> bytes:
    return hashlib.sha256(der).digest()[:8]


def _checked(pairs):
    if not 1 <= len(pairs) <= PAIRS_MAX:
        return None
    out = []
    seen = ({}, {})
    for ed_pem, pq_pem in pairs:
        try:
            ed = public_value.spki_der(ed_pem)
            pq = public_value.spki_der(pq_pem)
        except ValueError:
            return None
        if not public_value.canonical_spki(ed, "ed25519") or not public_value.canonical_spki(pq, "ml-dsa-87"):
            return None
        for table, der in zip(seen, (ed, pq)):
            if table.setdefault(_kid(der), der) != der:
                return None
        out.append((ed, pq, ed_pem))
    return out


def _policy(spec, named):
    if not isinstance(spec, dict):
        return None, _no("hybrid-policy-invalid", "policy")
    raw = spec.get("pins")
    if not isinstance(raw, list) or not raw:
        return None, _no("hybrid-policy-invalid", "policy")
    pairs = []
    for name in raw:
        if not isinstance(name, str) or name not in named:
            return None, _no("hybrid-policy-invalid", "policy")
        pairs.append(named[name])
    checked = _checked(pairs)
    if checked is None:
        return None, _no("hybrid-policy-invalid", "policy")
    return checked, None


def _roots(spec, named):
    if not isinstance(spec, dict):
        return None, None, _no("hybrid-policy-invalid", "roots")
    if any(key not in ("issuer", "payee", "arbiter") for key in spec):
        return None, None, _no("hybrid-policy-invalid", "roots")
    if "issuer" not in spec:
        return None, None, _no("hybrid-policy-invalid", "roots.issuer")
    groups = []
    arbiter = []
    for name in ("issuer", "payee", "arbiter"):
        if name not in spec or spec[name] is None:
            continue
        pins, res = _policy(spec[name], named)
        if res is not None:
            return None, None, _no("hybrid-policy-invalid", "roots." + name)
        groups.append(pins)
        if name == "arbiter":
            arbiter.extend(item[2] for item in pins)
    return groups, arbiter, None


def _take_hex(text, too_long):
    if utf16_units(text) > HEX_MAX:
        return None, too_long
    if utf16_units(text) % 2 == 1:
        return None, "hex-odd"
    for char in text:
        if char in "0123456789abcdef":
            continue
        if char in "ABCDEF":
            return None, "hex-not-lowercase"
        return None, "hex-not-hex"
    try:
        return bytes.fromhex(text), ""
    except ValueError:
        return None, "hex-not-hex"


def _parse_sign1(octets: bytes, allow_unprotected: bool = False):
    outer = decode(octets)
    if not isinstance(outer, list):
        raise Refusal("cbor-not-array")
    if len(outer) != 4:
        raise Refusal("cose-sign1-length")
    protected, unprotected, payload, signature = outer
    if not isinstance(protected, bytes) or not isinstance(payload, bytes) or not isinstance(signature, bytes):
        raise Refusal("cose-sign1-types")
    if not isinstance(unprotected, CborMap) or (unprotected.pairs and not allow_unprotected):
        raise Refusal("cose-sign1-unprotected")
    header = decode(protected)
    if not isinstance(header, CborMap):
        raise Refusal("cose-protected-header")
    return protected, header, payload, signature, unprotected


def _cose_detail(err: Exception) -> str:
    return err.name if isinstance(err, Refusal) else "cose-protected-header"


def _sig_structure(protected: bytes, payload: bytes) -> bytes:
    return encode(["Signature1", protected, b"", payload])


def _ed_verify(der: bytes, tbs: bytes, sig: bytes) -> bool:
    if len(der) != 44 or not der.startswith(public_value.ED25519_PREFIX):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(der[12:]).verify(sig, tbs)
    except (InvalidSignature, ValueError):
        return False
    return True


def _pq_verify(der: bytes, tbs: bytes, sig: bytes) -> bool:
    if not public_value.canonical_spki(der, "ml-dsa-87"):
        return False
    try:
        key = serialization.load_der_public_key(der)
        if not isinstance(key, MLDSA87PublicKey):
            return False
        key.verify(sig, tbs)
    except (InvalidSignature, ValueError):
        return False
    return True


def _looks_classic(obj: dict) -> bool:
    return any(key in obj for key in ("claims", "coseHex", "encoding", "signature", "publicKeyPem"))


def _open_wrapper(evidence):
    if not isinstance(evidence, dict):
        return None, "", _no("pq-suite-mismatch", "wrapper-type")
    if "hybrid" not in evidence:
        if _looks_classic(evidence):
            return None, "", _no("pq-signature-missing", "legacy-object")
        return None, "", _no("pq-suite-mismatch", "wrapper-members")
    if not _is_one(evidence["hybrid"]):
        return None, "", _no("pq-suite-mismatch", "wrapper-version")
    if "checkpoint" in evidence and "receipt" not in evidence:
        return None, "", _no("pq-suite-mismatch", "wrapper-role")
    if any(key not in ("hybrid", "receipt", "pqCoseHex") for key in evidence):
        return None, "", _no("pq-suite-mismatch", "wrapper-members")
    nested = evidence.get("receipt")
    if not isinstance(nested, dict):
        return None, "", _no("pq-suite-mismatch", "wrapper-role")
    if "pqCoseHex" not in evidence or evidence["pqCoseHex"] == "":
        return None, "", _no("pq-signature-missing", "pq-absent")
    if not isinstance(evidence["pqCoseHex"], str):
        return None, "", _no("pq-signature-bad", "pq-hex-type")
    return nested, evidence["pqCoseHex"], None


def _label_problem(header: CborMap, pq: bool, content_type: str) -> str:
    cty = header.get(3)
    if not pq and cty == "application/cedulon-receipt+cbor":
        if header.has(HDR_TYP) or header.has(HDR_KCWT):
            return "protected-label"
    blinded = cty == CTY_BLINDED
    saw_pair = False
    for key, _ in header.pairs:
        if type(key) is int and key in (1, 2, 3, 4):
            continue
        if blinded and type(key) is int and key in (HDR_TYP, HDR_SD_ALG):
            continue
        if key == PAIR_LABEL:
            saw_pair = True
            if not pq:
                return "classic-pair-label"
            continue
        return "protected-label"
    if pq and not saw_pair:
        return "pair-missing"
    return ""


def _kbt_label_problem(header: CborMap) -> str:
    for key, value in header.pairs:
        if type(key) is int and key in (1, 2, 3, 4, HDR_KCWT):
            continue
        if type(key) is int and key == HDR_TYP and value == KBT_TYP:
            continue
        if key == PAIR_LABEL:
            return "classic-pair-label"
        return "protected-label"
    return ""


def _pair_problem(header: CborMap, digest: bytes) -> str:
    if not header.has(PAIR_LABEL):
        return "pair-missing"
    value = header.get(PAIR_LABEL)
    if not isinstance(value, list) or len(value) != 3 or value[0] != 1 or type(value[0]) is not int:
        return "pair-value"
    algs = value[1]
    if not isinstance(algs, list) or len(algs) != 2 or algs[0] != -19 or algs[1] != -50:
        return "pair-value"
    if not isinstance(value[2], bytes) or len(value[2]) != len(digest):
        return "pair-value"
    if value[2] != digest:
        return "pair-digest"
    return ""


def _profile(classic: CborMap, pq: CborMap, classic_payload, pq_payload, classic_bytes, content_type, kbt=False) -> str:
    problem = _kbt_label_problem(classic) if kbt else _label_problem(classic, False, content_type)
    if problem == "":
        problem = _label_problem(pq, True, content_type)
    if problem:
        return problem
    if classic.get(1) != -19 or type(classic.get(1)) is not int:
        return "classic-alg"
    if pq.get(1) != -50 or type(pq.get(1)) is not int:
        return "pq-alg"
    if classic.get(3) != content_type or pq.get(3) != content_type:
        return "content-type"
    if content_type == CTY_BLINDED and (classic.get(HDR_TYP) != SD_CWT_TYP or classic.get(HDR_SD_ALG) != SD_ALG):
        return "protected-label"
    if classic_payload != pq_payload:
        return "payload"
    return _pair_problem(pq, hashlib.sha384(classic_bytes).digest())


def _classify(octets: bytes):
    try:
        protected, header, payload, signature, unprotected = _parse_sign1(octets, True)
    except Refusal:
        return "other", b""
    if header.get(HDR_TYP) == KBT_TYP and header.get(3) == CTY_KBT:
        kcwt = header.get(HDR_KCWT)
        if not isinstance(kcwt, list) or len(kcwt) != 4:
            return "other", b""
        if not all(isinstance(kcwt[i], bytes) for i in (0, 2, 3)):
            return "other", b""
        return "presentation", _reissued(kcwt[0], kcwt[2], kcwt[3])
    if header.get(HDR_TYP) == SD_CWT_TYP or header.get(3) == CTY_BLINDED:
        if not unprotected.pairs:
            return "issued", octets
        return "issued", _reissued(protected, payload, signature)
    return "other", b""


def _reissued(protected: bytes, payload: bytes, signature: bytes) -> bytes:
    return bytes([0x84]) + encode(protected) + b"\xa0" + encode(payload) + encode(signature)


def _open_halves(nested, pq_hex, content_type):
    if utf16_units(pq_hex) > HEX_MAX:
        return None, _no("pq-signature-bad", "pq-hex-too-long")
    classic_hex = nested.get("coseHex") if isinstance(nested, dict) else None
    if "coseHex" not in nested or not isinstance(classic_hex, str) or classic_hex == "":
        return None, _no("pq-suite-mismatch", "classic-hex-absent")
    if utf16_units(classic_hex) > HEX_MAX:
        return None, _no("pq-suite-mismatch", "classic-hex-too-long")
    classic_raw, detail = _take_hex(classic_hex, "classic-hex-too-long")
    if detail:
        return None, _no("pq-suite-mismatch", detail)
    classic_bytes = classic_raw
    if content_type == CTY_BLINDED:
        kind, issued = _classify(classic_raw)
        if kind != "other":
            classic_bytes = issued
    try:
        classic = _parse_sign1(classic_bytes)
    except Refusal as err:
        return None, _no("pq-suite-mismatch", _cose_detail(err))
    pq_raw, detail = _take_hex(pq_hex, "pq-hex-too-long")
    if detail:
        return None, _no("pq-signature-bad", detail)
    try:
        pq = _parse_sign1(pq_raw)
    except Refusal as err:
        return None, _no("pq-signature-bad", _cose_detail(err))
    problem = _profile(classic[1], pq[1], classic[2], pq[2], classic_bytes, content_type, False)
    if problem:
        return None, _no("pq-suite-mismatch", problem)
    return (nested, classic, pq, classic_bytes), None


def _find_pin(classic: CborMap, pq: CborMap, pins):
    ck, qk = classic.get(4), pq.get(4)
    if not isinstance(ck, bytes) or not isinstance(qk, bytes):
        return None, _no("pq-suite-mismatch", "cose-protected-header")
    for pin in pins:
        if _kid(pin[0]) == ck and _kid(pin[1]) == qk:
            return pin, None
    return None, _no("issuer-key-mismatch", "kid")


def _verify_halves(classic, pq, pin) -> Outcome:
    if len(pq[3]) != 4627:
        return _no("pq-signature-bad", "pq-signature-length")
    if len(classic[3]) != 64:
        return _no("classic-signature-bad", "classic-signature-length")
    if not _ed_verify(pin[0], _sig_structure(classic[0], classic[2]), classic[3]):
        return _no("classic-signature-bad", "classic-verify")
    if not _pq_verify(pin[1], _sig_structure(pq[0], pq[2]), pq[3]):
        return _no("pq-signature-bad", "pq-verify")
    return _ok()


def _envelope(evidence, pins, content_type, claims):
    nested, pq_hex, res = _open_wrapper(evidence)
    if res is not None:
        return res, None
    opened, res = _open_halves(nested, pq_hex, content_type)
    if res is not None:
        return res, None
    if claims is not None:
        rejected = claims(opened[1][2], opened[0])
        if rejected is not None:
            return rejected, None
    pin, res = _find_pin(opened[1][1], opened[2][1], pins)
    if res is not None:
        return res, None
    verdict = _verify_halves(opened[1], opened[2], pin)
    if not verdict.ok:
        return verdict, None
    return _ok(), pin


def _utf16_less(left: str, right: str) -> bool:
    return left.encode("utf-16-be") < right.encode("utf-16-be")


def _jcs_string(text: str) -> str:
    out = ['"']
    for char in text:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            raise Refusal("lone-surrogate")
        if char in '"\\':
            out.append("\\" + char)
        elif char == "\b":
            out.append("\\b")
        elif char == "\f":
            out.append("\\f")
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append("\\u00" + f"{code:02x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _jcs(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _jcs_string(value)
    if _is_number(value):
        number = _safe_int(value)
        if number is None:
            raise Refusal("non-finite-number")
        return str(number)
    if isinstance(value, list):
        return "[" + ",".join(_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda item: item.encode("utf-16-be"))
        return "{" + ",".join(_jcs_string(key) + ":" + _jcs(value[key]) for key in keys) + "}"
    raise Refusal("unencodable")


def _b64(text: str):
    try:
        raw = base64.b64decode(text, validate=True)
        if base64.b64encode(raw).decode("ascii") == text or base64.b64encode(raw).decode("ascii").rstrip("=") == text:
            return raw
    except (binascii.Error, ValueError):
        pass
    try:
        return base64.b64decode(text + "=" * ((4 - len(text) % 4) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None


def _std_b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _extract(evidence, policy, named, content_type, rail: bool) -> Outcome:
    pins, res = _policy(policy, named)
    if res is not None:
        return res
    if not isinstance(evidence, dict):
        return _no("pq-suite-mismatch", "wrapper-type")
    if any(key not in ("body", "signature", "publicKeyPem", "pqCoseHex") for key in evidence):
        return _no("pq-suite-mismatch", "wrapper-members")
    if "pqCoseHex" not in evidence or "signature" not in evidence:
        return _no("pq-signature-missing", "legacy-object")
    pq_hex = evidence["pqCoseHex"]
    if not isinstance(pq_hex, str):
        if pq_hex == "":
            return _no("pq-signature-missing", "pq-absent")
        return _no("pq-signature-bad", "pq-hex-type")
    if pq_hex == "":
        return _no("pq-signature-missing", "pq-absent")
    if utf16_units(pq_hex) > HEX_MAX:
        return _no("pq-signature-bad", "pq-hex-too-long")
    signature = evidence["signature"]
    if not isinstance(signature, str):
        return _no("classic-signature-bad", "classic-signature-type")
    carried = evidence.get("publicKeyPem")
    if not isinstance(carried, str):
        return _no("issuer-key-mismatch", "carried-key")
    try:
        carried_der = public_value.spki_der(carried)
    except ValueError:
        return _no("issuer-key-mismatch", "carried-key")
    if not public_value.canonical_spki(carried_der, "ed25519"):
        return _no("issuer-key-mismatch", "carried-key")
    body = evidence.get("body")
    shape = _rail_shape(body) if rail else _effect_shape(body)
    if shape:
        return _no("pq-suite-mismatch", shape)
    try:
        payload_text = _jcs(body)
    except Refusal as err:
        return _no("pq-suite-mismatch", err.name)
    classic_sig = _b64(signature)
    if classic_sig is None:
        return _no("pq-suite-mismatch", "anchored-octets")
    try:
        anchored = _jcs({"body": body, "signature": _std_b64(classic_sig), "spki": _std_b64(carried_der)}).encode()
    except Refusal:
        return _no("pq-suite-mismatch", "anchored-octets")
    payload = payload_text.encode()
    pq_raw, detail = _take_hex(pq_hex, "pq-hex-too-long")
    if detail:
        return _no("pq-signature-bad", detail)
    try:
        pq = _parse_sign1(pq_raw)
    except Refusal as err:
        return _no("pq-signature-bad", _cose_detail(err))
    problem = _extract_profile(pq[1], pq[2], payload, anchored, content_type)
    if problem:
        return _no("pq-suite-mismatch", problem)
    pq_kid = pq[1].get(4)
    if not isinstance(pq_kid, bytes):
        return _no("pq-suite-mismatch", "cose-protected-header")
    chosen = next((pin for pin in pins if _kid(pin[0]) == _kid(carried_der) and _kid(pin[1]) == pq_kid), None)
    if chosen is None or chosen[0] != carried_der:
        return _no("issuer-key-mismatch", "kid")
    if len(pq[3]) != 4627:
        return _no("pq-signature-bad", "pq-signature-length")
    if len(classic_sig) != 64:
        return _no("classic-signature-bad", "classic-signature-length")
    if not _ed_verify(chosen[0], payload, classic_sig):
        return _no("classic-signature-bad", "classic-verify")
    if not _pq_verify(chosen[1], _sig_structure(pq[0], pq[2]), pq[3]):
        return _no("pq-signature-bad", "pq-verify")
    return _ok()


def _extract_profile(header: CborMap, pq_payload, payload, anchored, content_type) -> str:
    saw = False
    for key, _ in header.pairs:
        if type(key) is int and key in (1, 3, 4):
            continue
        if key == PAIR_LABEL:
            saw = True
            continue
        return "protected-label"
    if not saw:
        return "pair-missing"
    if header.get(1) != -50 or type(header.get(1)) is not int:
        return "pq-alg"
    if header.get(3) != content_type:
        return "content-type"
    if pq_payload != payload:
        return "payload"
    return _pair_problem(header, hashlib.sha384(anchored).digest())


def _array_index(key: str):
    """A canonical decimal in [0, 2**32-2], the ECMAScript array-index range."""
    if not key or (len(key) > 1 and key[0] == "0"):
        return None
    if any(c < "0" or c > "9" for c in key):
        return None
    n = int(key)
    if n >= 4294967295:
        return None
    return n


def _unknown_effect(record: dict, allowed) -> str:
    """The first unknown member is the one Object.keys names.

    Integer indices come first, in ascending numeric order. Other keys keep
    the order json.loads gave the dict.
    """
    indices = []
    rest = []
    for key in record:
        if key in allowed:
            continue
        if _array_index(key) is not None:
            indices.append(key)
        else:
            rest.append(key)
    if indices:
        indices.sort(key=_array_index)
        return "unknown-effect-field-" + indices[0]
    if rest:
        return "unknown-effect-field-" + rest[0]
    return ""


def _rail_shape(body) -> str:
    if not isinstance(body, dict):
        return "missing-extract-body"
    for field in ("accountId", "railId", "windowStartMs", "windowEndMs", "settlements"):
        if field not in body:
            return "missing-extract-" + field
    if not isinstance(body["accountId"], str):
        return "missing-extract-accountId"
    if not isinstance(body["railId"], str):
        return "missing-extract-railId"
    if not _is_number(body["windowStartMs"]):
        return "missing-extract-windowStartMs"
    start = _safe_int(body["windowStartMs"])
    if start is None:
        return "malformed-extract-windowStartMs"
    if not _is_number(body["windowEndMs"]):
        return "missing-extract-windowEndMs"
    end = _safe_int(body["windowEndMs"])
    if end is None:
        return "malformed-extract-windowEndMs"
    if end <= start:
        return "malformed-extract-window"
    rows = body["settlements"]
    if not isinstance(rows, list):
        return "missing-extract-settlements"
    for row in rows:
        if not isinstance(row, dict):
            return "renamed-settlement-ref"
        for field in ("ref", "amount", "currency", "timestampMs"):
            if field not in row:
                return "renamed-settlement-" + field
        if not isinstance(row["ref"], str):
            return "renamed-settlement-ref"
        if not isinstance(row["amount"], str) or AMOUNT.fullmatch(row["amount"]) is None:
            return "renamed-settlement-amount"
        if not isinstance(row["currency"], str):
            return "renamed-settlement-currency"
        if not _is_number(row["timestampMs"]):
            return "renamed-settlement-timestampMs"
        if _safe_int(row["timestampMs"]) is None:
            return "malformed-settlement-timestampMs"
        if "beneficiary" in row and not isinstance(row["beneficiary"], str):
            return "malformed-settlement-beneficiary"
    if "clockSkewMs" in body:
        skew = _safe_int(body["clockSkewMs"])
        if skew is None or skew < 0:
            return "malformed-extract-clockSkewMs"
    return ""


def _effect_shape(body) -> str:
    if not isinstance(body, dict):
        return "missing-extract-body"
    extra = _unknown_effect(body, ("deciderId", "channelId", "windowStartMs", "windowEndMs", "effects"))
    if extra:
        return extra
    for field in ("deciderId", "channelId", "windowStartMs", "windowEndMs", "effects"):
        if field not in body:
            return "missing-extract-" + field
    if not isinstance(body["deciderId"], str) or body["deciderId"] == "":
        return "missing-extract-deciderId"
    if not isinstance(body["channelId"], str) or body["channelId"] == "":
        return "missing-extract-channelId"
    start, end = _safe_int(body["windowStartMs"]), _safe_int(body["windowEndMs"])
    if start is None:
        return "malformed-extract-windowStartMs"
    if end is None:
        return "malformed-extract-windowEndMs"
    if end <= start:
        return "malformed-extract-window"
    rows = body["effects"]
    if not isinstance(rows, list):
        return "missing-extract-effects"
    for row in rows:
        if not isinstance(row, dict):
            return "renamed-effect-ref"
        extra = _unknown_effect(row, ("ref", "effectHash", "effectClass", "timestampMs", "actor"))
        if extra:
            return extra
        for field in ("ref", "effectHash", "effectClass", "timestampMs"):
            if field not in row:
                return "renamed-effect-" + field
        if not isinstance(row["ref"], str) or row["ref"] == "":
            return "empty-effect-ref"
        if not isinstance(row["effectHash"], str) or HASH.fullmatch(row["effectHash"]) is None:
            return "malformed-effect-hash"
        if not isinstance(row["effectClass"], str) or row["effectClass"] == "":
            return "renamed-effect-effectClass"
        stamp = _safe_int(row["timestampMs"])
        if stamp is None:
            return "malformed-effect-timestampMs"
        if "actor" in row and not isinstance(row["actor"], str):
            return "malformed-effect-actor"
        if stamp < start or stamp >= end:
            return "effect-outside-window"
    return ""


def _manifest_payload(payload: bytes) -> bool:
    try:
        decoded = decode(payload)
    except Refusal:
        return False
    if not isinstance(decoded, CborMap):
        return False
    for label in (-70201, -70202, -70203, -70204, -70205):
        if not isinstance(decoded.get(label), str) or not decoded.has(label):
            return False
    exp = decoded.get(-70206)
    if not decoded.has(-70206) or type(exp) is not int or exp < 0 or exp > MAX_SAFE:
        return False
    ap2 = decoded.get(-70207)
    if not decoded.has(-70207) or (ap2 is not None and not isinstance(ap2, str)):
        return False
    if decoded.has(-70208) and not isinstance(decoded.get(-70208), str):
        return False
    return True


def _manifest_claims(payload, _nested):
    if not _manifest_payload(payload):
        return _no("pq-suite-mismatch", "claims")
    return None


def _text_claim(decoded: CborMap, label: int):
    value = decoded.get(label)
    if not decoded.has(label) or not isinstance(value, str):
        return None
    return value


def _text_or_null(decoded: CborMap, label: int):
    if not decoded.has(label):
        return None, False
    value = decoded.get(label)
    if value is None or isinstance(value, str):
        return value, True
    return None, False


def _decision_from(payload: bytes):
    try:
        decoded = decode(payload)
    except Refusal:
        return None
    if not isinstance(decoded, CborMap):
        return None
    out = {}
    ok_all = True
    for name, label in zip(
        ("decider", "subject", "requestHash", "policyHash", "reasonCode", "nonce"),
        (-70501, -70502, -70503, -70504, -70507, -70511),
    ):
        text = _text_claim(decoded, label)
        if text is None:
            ok_all = False
            text = ""
        out[name] = text
    for name, label in (
        ("inputsHash", -70505), ("ref", -70508), ("effectHash", -70509), ("prevRecordHash", -70512), ("effectClass", -70513),
    ):
        value, ok = _text_or_null(decoded, label)
        if not ok:
            ok_all = False
        out[name] = value
    decision = _text_claim(decoded, -70506)
    if decision not in ("allow", "deny", "defer"):
        return None
    out["decision"] = decision
    stamp = decoded.get(-70510)
    if not decoded.has(-70510) or type(stamp) is not int or stamp < 0 or stamp > MAX_SAFE:
        return None
    out["timestampMs"] = stamp
    if not ok_all:
        return None
    if HASH.fullmatch(out["requestHash"]) is None or HASH.fullmatch(out["policyHash"]) is None:
        return None
    for name in ("inputsHash", "effectHash", "prevRecordHash"):
        if isinstance(out[name], str) and HASH.fullmatch(out[name]) is None:
            return None
    if decision == "allow":
        if not out["ref"] or out["effectHash"] is None or not out["effectClass"]:
            return None
    elif out["effectHash"] is not None:
        return None
    return out


def _same_value(signed, presented) -> bool:
    if signed is None:
        return presented is None
    if isinstance(signed, str):
        return isinstance(presented, str) and presented == signed
    if isinstance(signed, bool):
        return presented is signed
    if type(signed) is int:
        return _safe_int(presented) == signed
    return False


def _decision_claims(payload, nested):
    signed = _decision_from(payload)
    presented = nested.get("claims") if isinstance(nested, dict) else None
    if signed is None or not isinstance(presented, dict) or len(presented) != len(DECISION_NAMES):
        return _no("pq-suite-mismatch", "claims")
    for name in DECISION_NAMES:
        if name not in presented or not _same_value(signed[name], presented[name]):
            return _no("pq-suite-mismatch", "claims")
    return None


def _wrapped(evidence, policy, named, content_type, allowed, claims) -> Outcome:
    pins, res = _policy(policy, named)
    if res is not None:
        return res
    if not isinstance(evidence, dict):
        return _no("pq-suite-mismatch", "wrapper-type")
    if "hybrid" in evidence and isinstance(evidence.get("receipt"), dict):
        if any(key not in allowed for key in evidence["receipt"]):
            return _no("pq-suite-mismatch", "wrapper-members")
    verdict, _pin = _envelope(evidence, pins, content_type, claims)
    return verdict


_INCLUSION = {
    "members": ("statementHash", "index", "treeHead", "issuerPublicKeyPem", "coseHex", "alg", "treeSize", "witnessPqCoseHex"),
    "classic": "coseHex",
    "pq": "witnessPqCoseHex",
    "policy": "witnessPolicy",
    "bounded": (),
}
_COUNTER = {
    "members": ("encoding", "coseHex", "counterCoseHex", "counterPqCoseHex"),
    "classic": "counterCoseHex",
    "pq": "counterPqCoseHex",
    "policy": "payeePolicy",
    "bounded": ("coseHex",),
}


def _sibling(evidence, policy, named, form, content_type, check) -> Outcome:
    pins, res = _policy(policy, named)
    if res is not None:
        return res
    if not isinstance(evidence, dict):
        return _no("pq-suite-mismatch", "wrapper-type")
    members = {}
    allowed = set(form["members"])
    for key, value in evidence.items():
        if key in TRUST or key == form["policy"]:
            return _no("pq-suite-mismatch", "wrapper-members")
        if key in allowed:
            members[key] = value
    for name in form["bounded"]:
        if isinstance(members.get(name), str) and utf16_units(members[name]) > HEX_MAX:
            return _no("pq-suite-mismatch", "classic-hex-too-long")
    classic_hex = members.get(form["classic"])
    if not isinstance(classic_hex, str) or classic_hex == "":
        return _no("pq-suite-mismatch", "classic-hex-absent")
    if form["pq"] not in members:
        return _no("pq-signature-missing", "legacy-object")
    pq_value = members[form["pq"]]
    if pq_value == "":
        return _no("pq-signature-missing", "pq-absent")
    if not isinstance(pq_value, str):
        return _no("pq-signature-bad", "pq-hex-type")
    verdict, pin = _envelope({"hybrid": 1, "receipt": {"coseHex": classic_hex}, "pqCoseHex": pq_value}, pins, content_type, None)
    if not verdict.ok:
        return verdict
    if not check(members, pin):
        return _no("classic-signature-bad", "classic-record")
    return _ok()


def _inclusion_classic(members, pin) -> bool:
    carried = members.get("issuerPublicKeyPem")
    if not isinstance(carried, str):
        return False
    if "alg" in members and members["alg"] != RFC9162:
        return False
    try:
        carried_der = public_value.spki_der(carried)
    except ValueError:
        return False
    if carried_der != pin[0]:
        return False
    raw, detail = _take_hex(members.get("coseHex", ""), "classic-hex-too-long")
    if detail or not isinstance(members.get("coseHex"), str):
        return False
    try:
        msg = _parse_sign1(raw)
    except Refusal:
        return False
    if not _ed_verify(pin[0], _sig_structure(msg[0], msg[2]), msg[3]) or msg[1].get(3) != CTY_INCLUSION:
        return False
    try:
        payload = decode(msg[2])
    except Refusal:
        return False
    if not isinstance(payload, CborMap):
        return False
    statement, index, head = payload.get(1), payload.get(2), payload.get(3)
    if not payload.has(1) or not payload.has(2) or not payload.has(3):
        return False
    if not isinstance(statement, str) or type(index) is not int or index < 0 or not isinstance(head, str):
        return False
    if HASH.fullmatch(statement) is None or HASH.fullmatch(head) is None:
        return False
    if members.get("statementHash") != statement or not _same_value(index, members.get("index")) or members.get("treeHead") != head:
        return False
    count = len(payload.pairs)
    if count == 3:
        return not payload.has(4) and not payload.has(5) and "alg" not in members and "treeSize" not in members
    if count != 5:
        return False
    size, alg = payload.get(4), payload.get(5)
    if not payload.has(4) or not payload.has(5) or type(size) is not int or size < 1 or size > 0xFFFFFFFF or alg != RFC9162:
        return False
    return members.get("alg") == RFC9162 and _same_value(size, members.get("treeSize"))


def _counter_classic(members, pin) -> bool:
    if members.get("encoding") != "cose":
        return False
    counter_hex, cose_hex = members.get("counterCoseHex"), members.get("coseHex")
    if not isinstance(counter_hex, str) or not isinstance(cose_hex, str) or counter_hex == "" or cose_hex == "":
        return False
    raw, detail = _take_hex(counter_hex, "classic-hex-too-long")
    if detail:
        return False
    try:
        msg = _parse_sign1(raw)
    except Refusal:
        return False
    if not _ed_verify(pin[0], _sig_structure(msg[0], msg[2]), msg[3]) or msg[1].get(3) != CTY_COUNTER:
        return False
    try:
        payload = decode(msg[2])
    except Refusal:
        return False
    if not isinstance(payload, CborMap) or not isinstance(payload.get(-70401), bytes):
        return False
    issuer, detail = _take_hex(cose_hex, "classic-hex-too-long")
    return detail == "" and payload.get(-70401) == issuer


def _prepare(evidence) -> Outcome:
    receipt = evidence.get("receipt") if isinstance(evidence, dict) else None
    if not isinstance(receipt, dict):
        return _ok()
    for key, value in receipt.items():
        if key not in ("claims", "coseHex", "publicKeyPem", "signature"):
            return _blank("dispute-shape")
        if key in ("publicKeyPem", "signature") and not isinstance(value, str):
            return _blank("dispute-shape")
    return _ok()


def _under_roots(evidence, groups, content_type):
    last = _no("issuer-key-mismatch", "kid")
    for group in groups:
        verdict, pin = _envelope(evidence, group, content_type, None)
        if verdict.ok:
            return verdict, pin
        if verdict.code != "issuer-key-mismatch" or verdict.detail != "kid":
            return verdict, None
        last = verdict
    return last, None


def _read_cose(cose_hex, content_type):
    if not isinstance(cose_hex, str):
        return None, b"", "dispute-shape"
    raw, detail = _take_hex(cose_hex, "cbor-too-large")
    if detail:
        return None, b"", detail if detail != "classic-hex-too-long" else detail
    try:
        msg = _parse_sign1(raw)
    except Refusal as err:
        return None, b"", _cose_detail(err)
    if msg[1].get(3) != content_type:
        return None, b"", "dispute-shape"
    return msg, raw, ""


def _finish_opening(opening, pin, held):
    receipt = opening.get("receipt")
    if not isinstance(receipt, dict) or not isinstance(receipt.get("coseHex"), str):
        return None, b"", _blank("dispute-shape")
    msg, raw, code = _read_cose(receipt["coseHex"], CTY_OPENING)
    if code:
        return None, b"", _blank(code)
    signed, signed_code = _opening_payload(msg[2])
    if signed_code:
        return None, b"", _blank(signed_code)
    presented, presented_code = _normalize_opening(receipt.get("claims"), True, False)
    if presented_code or presented != signed:
        return None, b"", _blank("dispute-shape")
    thumb = _thumb(pin[2])
    if thumb is None or thumb != signed[2]:
        return None, b"", _blank("opener-mismatch")
    held_set = set(held)
    if any(item not in held_set for item in signed[1]):
        return None, b"", _blank("receipt-unheld")
    return signed, raw, _ok()


def _opening(opening, groups, held) -> Outcome:
    prepared = _prepare(opening)
    if not prepared.ok:
        return prepared
    verdict, pin = _under_roots(opening, groups, CTY_OPENING)
    if not verdict.ok:
        return verdict
    _signed, _raw, result = _finish_opening(opening, pin, held)
    return result


def _disclosure_cose(disclosure):
    receipt = disclosure.get("receipt") if isinstance(disclosure, dict) else None
    if not isinstance(receipt, dict) or not isinstance(receipt.get("coseHex"), str):
        return None
    return receipt["coseHex"]


def _read_disclosure(cose_hex):
    msg, raw, code = _read_cose(cose_hex, CTY_DISCLOSURE)
    if code:
        return None, "", code
    body, body_code = _disclosure_payload(msg[2], False)
    if body_code:
        return None, "", "dispute-shape"
    return body, hashlib.sha256(raw).hexdigest(), ""


def _retention_against(statement, pin, disclosed, digest) -> Outcome:
    receipt = statement.get("receipt") if isinstance(statement, dict) else None
    if not isinstance(receipt, dict) or not isinstance(receipt.get("coseHex"), str):
        return _blank("dispute-shape")
    msg, _raw, code = _read_cose(receipt["coseHex"], CTY_RETENTION)
    if code:
        return _blank(code)
    decoded, decoded_code = _retention_payload(msg[2])
    if decoded_code:
        return _blank(decoded_code)
    presented, presented_code = _normalize_retention(receipt.get("claims"), True)
    if presented_code or presented != decoded:
        return _blank("dispute-shape")
    if decoded[1] != disclosed[0]:
        return _blank("retention-dispute-mismatch")
    thumb = _thumb(pin[2])
    if decoded[0] != disclosed[1] or thumb is None or thumb != decoded[0]:
        return _blank("retention-thumbprint-mismatch")
    if decoded[5] != digest or HASH.fullmatch(decoded[5] or "") is None or HASH.fullmatch(digest or "") is None:
        return _blank("retention-record-hash")
    if decoded[3] > disclosed[5]:
        return _blank("retention-until-exceeded")
    names = {name for _digest, row_names in disclosed[3] for name in row_names}
    if any(name not in names for name in decoded[2]):
        return _blank("retention-claim-undisclosed")
    return _ok()


def _retention(statement, disclosure, pins) -> Outcome:
    prepared = _prepare(statement)
    if not prepared.ok:
        return prepared
    verdict, pin = _envelope(statement, pins, CTY_RETENTION, None)
    if not verdict.ok:
        return verdict
    cose_hex = _disclosure_cose(disclosure)
    if cose_hex is None:
        return _blank("dispute-shape")
    disclosed, digest, code = _read_disclosure(cose_hex)
    if code:
        return _blank(code)
    return _retention_against(statement, pin, disclosed, digest)


def _disclosure_claims(payload, nested):
    if not isinstance(nested, dict) or nested.get("encoding") != "cose":
        return _no("pq-suite-mismatch", "encoding")
    presented = nested.get("claims")
    if not isinstance(presented, dict):
        return _no("pq-suite-mismatch", "claims")
    signed, code = _disclosure_payload(payload, True)
    if code:
        return _no("pq-suite-mismatch", "claims")
    got, got_code = _normalize_disclosure(presented, True, True)
    if got_code or got != signed:
        return _no("pq-suite-mismatch", "claims")
    return None


def _allowed(opened, arbiter):
    allowed = set(opened[3])
    allowed.add(opened[2])
    for pem in arbiter:
        thumb = _thumb(pem)
        if thumb is not None:
            allowed.add(thumb)
    return allowed


def _bind(signed, opened, allowed, held) -> str:
    if signed[0] != opened[0]:
        return "dispute-id-mismatch"
    if signed[1] not in allowed:
        return "recipient-not-party"
    requested = {row[0]: row[1] for row in opened[4]}
    open_hashes = set(opened[1])
    held_set = set(held)
    for digest, names in signed[3]:
        if digest not in open_hashes or digest not in held_set:
            return "receipt-unheld"
        for name in names:
            refusal = claim_refusal(name, requested.get(digest, ()), opened[5])
            if refusal:
                return refusal
    return ""


def _verify_disclosure(record, opening, policy, groups, arbiter, held):
    verdict, _pin = _envelope(record, policy, CTY_DISCLOSURE, _disclosure_claims)
    if not verdict.ok:
        return None, None, verdict.code
    cose_hex = _disclosure_cose(record)
    if cose_hex is None:
        return None, None, "dispute-shape"
    msg, _raw, code = _read_cose(cose_hex, CTY_DISCLOSURE)
    if code:
        return None, None, code
    signed, signed_code = _disclosure_payload(msg[2], False)
    if signed_code:
        return None, None, signed_code
    prepared = _prepare(opening)
    if not prepared.ok:
        return None, None, prepared.code
    open_verdict, pin = _under_roots(opening, groups, CTY_OPENING)
    if not open_verdict.ok:
        return None, None, open_verdict.code
    opened, open_raw, done = _finish_opening(opening, pin, held)
    if not done.ok:
        return None, None, done.code
    if signed[6] != hashlib.sha256(open_raw).hexdigest() or HASH.fullmatch(signed[6]) is None:
        return None, None, "opening-unverified"
    refusal = _bind(signed, opened, _allowed(opened, arbiter), held)
    if refusal:
        return None, None, refusal
    return signed, opened, ""


def _stated(statement, disclosure, pins, disclosed):
    prepared = _prepare(statement)
    if not prepared.ok:
        return prepared.code, None
    verdict, pin = _envelope(statement, pins, CTY_RETENTION, None)
    if not verdict.ok:
        return verdict.code, None
    cose_hex = _disclosure_cose(disclosure)
    if cose_hex is None:
        return "dispute-shape", None
    decoded, digest, code = _read_disclosure(cose_hex)
    if code:
        return code, None
    if decoded != disclosed:
        return "dispute-shape", None
    result = _retention_against(statement, pin, disclosed, digest)
    body = None
    receipt = statement.get("receipt") if isinstance(statement, dict) else None
    if isinstance(receipt, dict) and isinstance(receipt.get("coseHex"), str):
        msg, _raw, read_code = _read_cose(receipt["coseHex"], CTY_RETENTION)
        if read_code == "":
            decoded_body, decoded_code = _retention_payload(msg[2])
            if not decoded_code:
                body = decoded_body
    if result.ok:
        return "", body
    if result.code in BOUND:
        return result.code, body
    return result.code, None


def _retention_report(disclosed, opened, code, body) -> Report:
    if code and (code not in BOUND or body is None):
        return Report(False, "conditional", code, [], [])
    if body is None:
        return Report(False, "conditional", "dispute-shape", [], [])
    readable = claims_read_by(opened[5])
    findings = ["recipient-claims-exceed-check" for name in body[2] if name not in readable]
    if findings:
        return Report(False, "unconditional", None, findings, [])
    if code:
        return Report(False, "conditional", code, [], [])
    if any(check not in set(opened[5]) for check in body[4]):
        return Report(False, "conditional", "retention-check-not-opened", [], [])
    return Report(True, "unconditional", None, [], [])


def _dispute(evidence, caller, named) -> Report:
    groups, arbiter, roots_res = _roots(caller.get("roots"), named)
    if roots_res is not None:
        return Report(False, "conditional", "hybrid-policy-invalid", [], [])
    policy, pol_res = _policy(caller.get("policy"), named)
    if pol_res is not None:
        return Report(False, "conditional", "hybrid-policy-invalid", [], [])
    if any(key in evidence for key in ("pins", "roots", "policy", "recipientPolicy")):
        return Report(False, "conditional", "dispute-trust-not-input", [], [])
    opening, disclosure = evidence.get("opening"), evidence.get("disclosure")
    held = _strings(caller.get("heldReceiptHashes"))
    if not isinstance(opening, dict) or not isinstance(disclosure, dict) or held is None:
        return Report(False, "conditional", "dispute-shape", [], [])
    disclosed, opened, code = _verify_disclosure(disclosure, opening, policy, groups, arbiter, held)
    if code:
        return Report(False, "conditional", code, [], [])
    if "retention" not in evidence or evidence["retention"] is None:
        return Report(True, "conditional", None, [], ["recipient-retention-unstated"])
    if "recipientPolicy" not in caller or caller["recipientPolicy"] is None:
        return Report(False, "conditional", "retention-signature", [], [])
    pins, rec_res = _policy(caller["recipientPolicy"], named)
    if rec_res is not None:
        return Report(False, "conditional", "retention-signature", [], [])
    statement = evidence["retention"]
    if not isinstance(statement, dict):
        return Report(False, "conditional", "dispute-shape", [], [])
    stated_code, body = _stated(statement, disclosure, pins, disclosed)
    if stated_code == "issuer-key-mismatch":
        return Report(False, "conditional", "retention-signature", [], [])
    return _retention_report(disclosed, opened, stated_code, body)


def _decode_loose(data: bytes):
    if len(data) > MAX_INPUT:
        raise Refusal("cbor-too-large")
    value, end = _item_loose(data, 0, 0)
    if end != len(data):
        raise Refusal("cbor-trailing")
    return value


def _item_loose(data: bytes, pos: int, depth: int):
    if depth > MAX_DEPTH:
        raise Refusal("cbor-too-deep")
    _need(data, pos, 1)
    head = data[pos]
    major, info = head >> 5, head & 0x1F
    pos += 1
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
        if info == 24:
            _need(data, pos, 1)
            value = data[pos]
            pos += 1
            if value < 32:
                raise Refusal("cbor-non-deterministic")
            return Simple(value), pos
        raise Refusal("cbor-unsupported")
    if major == 6:
        raise Refusal("cbor-unsupported")
    arg, pos = _argument(data, pos, info)
    if major == 0:
        if arg > MAX_SAFE:
            raise Refusal("cbor-too-large")
        return arg, pos
    if major == 1:
        if arg >= MAX_SAFE:
            raise Refusal("cbor-too-large")
        return -1 - arg, pos
    if major in (2, 3):
        if arg > MAX_STRING:
            raise Refusal("cbor-too-large")
        _need(data, pos, arg)
        raw = bytes(data[pos : pos + arg])
        pos += arg
        if major == 2:
            return raw, pos
        try:
            return raw.decode("utf-8"), pos
        except UnicodeDecodeError:
            raise Refusal("cbor-invalid-text") from None
    if major == 4:
        if arg > MAX_ITEMS:
            raise Refusal("cbor-too-large")
        out = []
        for _ in range(arg):
            value, pos = _item_loose(data, pos, depth + 1)
            out.append(value)
        return out, pos
    if arg > MAX_ITEMS:
        raise Refusal("cbor-too-large")
    pairs = []
    previous = None
    for _ in range(arg):
        start = pos
        key, pos = _item_loose(data, pos, depth + 1)
        encoded = bytes(data[start:pos])
        if previous is not None:
            if encoded == previous:
                raise Refusal("cbor-duplicate-key")
            if encoded < previous:
                raise Refusal("cbor-non-deterministic")
        previous = encoded
        value, pos = _item_loose(data, pos, depth + 1)
        pairs.append((key, value))
    return CborMap(tuple(pairs)), pos


def _holder_field(receipt):
    if "holderPqCoseHex" not in receipt or receipt["holderPqCoseHex"] in (None, ""):
        return receipt.get("holderPqCoseHex"), None
    value = receipt["holderPqCoseHex"]
    if not isinstance(value, str):
        return None, _no("pq-signature-bad", "pq-hex-type")
    if utf16_units(value) > HEX_MAX:
        return None, _no("pq-signature-bad", "pq-hex-too-long")
    return value, None


def _blinded_claims(payload, _nested):
    try:
        decoded = _decode_loose(payload)
    except Refusal:
        return _no("pq-suite-mismatch", "payload")
    if not isinstance(decoded, CborMap):
        return _no("pq-suite-mismatch", "payload")
    if not decoded.has(8) or not isinstance(decoded.get(8), CborMap):
        return _no("pq-suite-mismatch", "cnf")
    if not isinstance(decoded.get(1), str) or not decoded.has(1):
        return _no("pq-suite-mismatch", "iss")
    if not isinstance(decoded.get(2), str) or not decoded.has(2):
        return _no("pq-suite-mismatch", "iss")
    return None


def _holder_raw(value):
    if not isinstance(value, CborMap) or len(value.pairs) != 1:
        return None
    key = value.get(1)
    if not isinstance(key, CborMap) or len(key.pairs) != 3:
        return None
    if key.get(1) != 7 or key.get(3) != -50 or not isinstance(key.get(-1), bytes) or len(key.get(-1)) != 2592:
        return None
    der = public_value.MLDSA87_PREFIX + key.get(-1)
    try:
        loaded = serialization.load_der_public_key(der)
    except ValueError:
        return None
    if not isinstance(loaded, MLDSA87PublicKey):
        return None
    return key.get(-1)


def _holder_half(kbt: bytes, hex_value, raw_key: bytes) -> Outcome:
    if hex_value in (None, ""):
        return _no("pq-signature-missing", "pq-absent")
    if not isinstance(hex_value, str):
        return _no("pq-signature-bad", "pq-hex-type")
    if utf16_units(hex_value) > HEX_MAX:
        return _no("pq-signature-bad", "pq-hex-too-long")
    try:
        classic = _parse_sign1(kbt, True)
    except Refusal as err:
        return _no("pq-suite-mismatch", _cose_detail(err))
    pq_raw, detail = _take_hex(hex_value, "pq-hex-too-long")
    if detail:
        return _no("pq-signature-bad", detail)
    try:
        pq = _parse_sign1(pq_raw)
    except Refusal as err:
        return _no("pq-signature-bad", _cose_detail(err))
    problem = _profile(classic[1], pq[1], classic[2], pq[2], kbt, CTY_KBT, True)
    if problem:
        return _no("pq-suite-mismatch", problem)
    der = public_value.MLDSA87_PREFIX + raw_key
    if not isinstance(pq[1].get(4), bytes) or pq[1].get(4) != _kid(der):
        return _no("issuer-key-mismatch", "kid")
    if len(pq[3]) != 4627:
        return _no("pq-signature-bad", "pq-signature-length")
    if not _pq_verify(der, _sig_structure(pq[0], pq[2]), pq[3]):
        return _no("pq-signature-bad", "pq-verify")
    return _ok()


def _identity(prefix: str, der: bytes) -> str:
    return prefix + hashlib.sha256(der).hexdigest()


def _cose_ed(octets: bytes, der: bytes, content_type: str, open_header: bool = False) -> bool:
    try:
        msg = _parse_sign1(octets, open_header)
    except Refusal:
        return False
    if msg[1].get(3) != content_type or msg[1].get(1) != -19:
        return False
    return _ed_verify(der, _sig_structure(msg[0], msg[2]), msg[3])


def _cose_key_der(key):
    if not isinstance(key, CborMap) or key.get(1) != 1 or key.get(-1) != 6:
        return None
    raw = key.get(-2)
    if not isinstance(raw, bytes) or len(raw) != 32:
        return None
    der = public_value.ED25519_PREFIX + raw
    if not public_value.canonical_spki(der, "ed25519"):
        return None
    return der


def _bound_holder(payload: CborMap):
    sub = payload.get(2)
    cnf = payload.get(8)
    if not isinstance(sub, str) or not isinstance(cnf, CborMap):
        return None
    der = _cose_key_der(cnf.get(1))
    if der is None or sub != _identity("cedulon:holder:", der):
        return None
    return der


def _audience(value, present: bool, expected: str) -> bool:
    if not present:
        return True
    if isinstance(value, str):
        return value == expected
    if not isinstance(value, list):
        return False
    found = False
    for item in value:
        if not isinstance(item, str):
            return False
        if item == expected:
            found = True
    return found


def _uint_claim(value) -> bool:
    return type(value) is int and 0 <= value <= MAX_SAFE


def _presentation(presentation: bytes, aud: str, pins):
    if _classify(presentation)[0] != "presentation":
        return None, "missing-kbt"
    try:
        outer = _parse_sign1(presentation, True)
    except Refusal:
        return None, "missing-kbt"
    kcwt = outer[1].get(HDR_KCWT)
    if not isinstance(kcwt, list) or len(kcwt) != 4:
        return None, "missing-kbt"
    protected, unprot, payload_bytes, sig = kcwt
    if not isinstance(protected, bytes) or not isinstance(unprot, CborMap) or not isinstance(payload_bytes, bytes) or not isinstance(sig, bytes):
        return None, "missing-kbt"
    issued = _reissued(protected, payload_bytes, sig)
    pin = next((item for item in pins if _cose_ed(issued, item[0], CTY_BLINDED)), None)
    if pin is None:
        return None, "issuer-signature"
    try:
        payload = _decode_loose(payload_bytes)
        inner = decode(protected)
    except Refusal:
        return None, "issuer-signature"
    if not isinstance(payload, CborMap) or not isinstance(inner, CborMap):
        return None, "issuer-signature"
    if inner.get(HDR_TYP) != SD_CWT_TYP or inner.get(HDR_SD_ALG) != SD_ALG or inner.get(3) != CTY_BLINDED:
        return None, "issuer-signature"
    if not isinstance(payload.get(2), str) or not payload.has(2):
        return None, "issuer-signature"
    if payload.get(1) != _identity("cedulon:issuer:", pin[0]):
        return None, "issuer-signature"
    if not _audience(payload.get(3), payload.has(3), aud):
        return None, "kbt-aud"
    try:
        kbt = _decode_loose(outer[2])
    except Refusal:
        return None, "kbt-claims"
    if not isinstance(kbt, CborMap) or kbt.has(1) or kbt.has(2):
        return None, "kbt-claims"
    if kbt.get(3) != aud:
        return None, "kbt-aud"
    has_iat, has_cti = kbt.has(6), kbt.has(7)
    if has_iat == has_cti:
        return None, "kbt-time"
    if has_iat and not _uint_claim(kbt.get(6)):
        return None, "kbt-time"
    if has_cti and not isinstance(kbt.get(7), bytes):
        return None, "kbt-time"
    holder = _bound_holder(payload)
    if holder is None or not _cose_ed(presentation, holder, CTY_KBT, True):
        return None, "kbt-cnf"
    digests = payload.get(Simple(59))
    if not payload.has(Simple(59)) or not isinstance(digests, list) or any(not isinstance(item, bytes) or len(item) != 32 for item in digests):
        return None, "issuer-signature"
    revealed = {}
    if unprot.has(HDR_SD_CLAIMS):
        items = unprot.get(HDR_SD_CLAIMS)
        if not isinstance(items, list) or not items:
            return None, "sd-claims-empty"
        seen_digest, seen_key = set(), set()
        for item in items:
            if not isinstance(item, bytes):
                return None, "disclosure-digest-mismatch"
            digest = hashlib.sha256(encode(item)).digest()
            if digest in seen_digest:
                return None, "duplicate-disclosure"
            seen_digest.add(digest)
            try:
                parts = _decode_loose(item)
            except Refusal:
                return None, "disclosure-digest-mismatch"
            if not isinstance(parts, list) or not parts or not isinstance(parts[0], bytes) or len(parts[0]) != 16:
                return None, "disclosure-digest-mismatch"
            if len(parts) == 1:
                if digest not in digests:
                    return None, "disclosure-digest-mismatch"
                continue
            if len(parts) != 3 or type(parts[2]) is not int or parts[2] not in REDACTABLE:
                return None, "disclosure-digest-mismatch"
            if payload.has(parts[2]) or parts[2] in seen_key or digest not in digests:
                return None, "disclosure-structural" if payload.has(parts[2]) else ("duplicate-disclosure" if parts[2] in seen_key else "disclosure-digest-mismatch")
            seen_key.add(parts[2])
            revealed[parts[2]] = parts[1]
    fields = {}
    for name, label in (("policy", -70005), ("manifest", -70006), ("nonce", -70010), ("prev", -70011), ("outcome", -70012)):
        value, ok = _text_or_null(payload, label)
        if not ok:
            return None, "issuer-signature"
        fields[name] = value
    if not payload.has(-70007) or type(payload.get(-70007)) is not bool or not payload.has(-70009) or not _is_number(payload.get(-70009)):
        return None, "issuer-signature"
    policy, manifest, nonce, prev, outcome = (fields[name] for name in ("policy", "manifest", "nonce", "prev", "outcome"))
    if not isinstance(policy, str) or policy == "" or not isinstance(nonce, str) or nonce == "" or outcome not in ("settled", "aborted"):
        return None, "issuer-signature"
    if manifest is not None and not isinstance(manifest, str):
        return None, "issuer-signature"
    if prev is not None and not isinstance(prev, str):
        return None, "issuer-signature"
    amount = None
    x402_nil = False
    x402_set = False
    for label, is_ref in ((-70001, False), (-70002, False), (-70003, False), (-70004, False), (-70008, True)):
        if label in revealed:
            value = revealed[label]
        elif payload.has(label):
            value = payload.get(label)
        else:
            continue
        if is_ref:
            if value is not None and not isinstance(value, str):
                return None, "disclosure-digest-mismatch"
            x402_nil = value is None
            x402_set = True
            continue
        if not isinstance(value, str):
            return None, "disclosure-digest-mismatch"
        if label == -70003:
            amount = value
    if not _uint_claim(payload.get(-70009)) or len(nonce.encode()) < 16:
        return None, "issuer-signature"
    if payload.get(-70007) != (manifest is None):
        return None, "issuer-signature"
    if HASH.fullmatch(policy) is None:
        return None, "issuer-signature"
    if isinstance(manifest, str) and HASH.fullmatch(manifest) is None:
        return None, "issuer-signature"
    if isinstance(prev, str) and HASH.fullmatch(prev) is None:
        return None, "issuer-signature"
    if amount is not None and AMOUNT.fullmatch(amount) is None:
        return None, "issuer-signature"
    if outcome == "settled" and x402_set and x402_nil:
        return None, "issuer-signature"
    return payload, ""


def _holder(evidence, pins, aud: str) -> Outcome:
    receipt = evidence.get("receipt")
    if not isinstance(receipt, dict):
        return _no("pq-suite-mismatch", "presented-object")
    holder_value, stop = _holder_field(receipt)
    if stop is not None:
        return stop
    verdict, _pin = _envelope(evidence, pins, CTY_BLINDED, _blinded_claims)
    if not verdict.ok:
        return verdict
    cose_hex = receipt.get("coseHex")
    if not isinstance(cose_hex, str):
        return _no("pq-suite-mismatch", "classic-hex")
    raw, detail = _take_hex(cose_hex, "classic-hex-too-long")
    if detail:
        return _no("pq-suite-mismatch", "classic-hex")
    if _classify(raw)[0] != "presentation":
        return _no("pq-suite-mismatch", "missing-kbt")
    if aud == "":
        return _no("pq-suite-mismatch", "kbt-aud")
    payload, code = _presentation(raw, aud, pins)
    if code:
        return _no("pq-suite-mismatch", code)
    if not payload.has(-71101):
        return _no("pq-signature-missing", "legacy-object")
    raw_key = _holder_raw(payload.get(-71101))
    if raw_key is None:
        return _no("pq-suite-mismatch", "holder-key")
    return _holder_half(raw, holder_value, raw_key)
