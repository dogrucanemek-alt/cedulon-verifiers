"""Dispute openings, disclosure records and retention statements.

The functions under test take a case's inputs only. This file reads
vectors/dispute-v1.json and compares. The 45 main results and the 12 opening
chain reports are 57 comparisons. The other tests cover the checks the fixed
vectors do not exercise on their own.
"""

import copy
import hashlib
import inspect
from pathlib import Path

import pytest

from cedulon_verify.cbor import decode

VECTOR_DIR = Path(__file__).resolve().parents[2] / "vectors"
DISPUTE = __import__("cedulon_verify").loads((VECTOR_DIR / "dispute-v1.json").read_text(encoding="utf-8"))
CASES = DISPUTE["cases"]
BY_ID = {case["id"]: case for case in CASES}
CTY = b"application/cedulon-disclosure-record"

# Redactable claims per control-field row. Structural claims are not rows.
EXPECTED_CLAIMS = {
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


def api():
    from cedulon_verify.dispute import (
        CHECK_CLAIMS,
        check_name,
        claim_refusal,
        verify_disclosure,
        verify_dispute,
        verify_opening,
    )

    return verify_opening, verify_disclosure, verify_dispute, CHECK_CLAIMS, check_name, claim_refusal


def assert_verdict(result, expected, label):
    assert result.ok is expected["ok"], f"{label}: ok {result.ok} code {result.code}"
    if expected["ok"]:
        assert not result.code, f"{label}: accepted result carries {result.code}"
    else:
        assert result.code == expected["code"], f"{label}: {result.code}"


def assert_report(result, expected, label):
    assert result.ok is expected["ok"], f"{label}: ok {result.ok} refused {result.refused}"
    assert result.guarantee == expected["guarantee"], f"{label}: {result.guarantee}"
    if "refused" in expected:
        assert result.refused == expected["refused"], f"{label}: {result.refused}"
    else:
        assert not result.refused, f"{label}: unexpected refused {result.refused}"
    assert sorted(result.findings) == sorted(expected["findings"]), f"{label}: findings {result.findings}"
    assert sorted(result.warnings) == sorted(expected["warnings"]), f"{label}: warnings {result.warnings}"


def replace_once(haystack: bytes, old: bytes, new: bytes) -> bytes:
    assert len(old) == len(new) and old != new
    found = haystack.find(old)
    assert found >= 0 and haystack.find(old, found + 1) < 0
    out = bytearray(haystack)
    out[found : found + len(old)] = new
    return bytes(out)


@pytest.fixture(scope="module")
def dispute_api():
    return api()


def test_dispute_file_has_45_cases_and_12_openings():
    assert len(CASES) == 45
    assert sum(case["kind"] == "opening" for case in CASES) == 12


def test_verifying_functions_take_inputs_only(dispute_api):
    verify_opening, verify_disclosure, verify_dispute, _, _, _ = dispute_api
    for fn in (verify_opening, verify_disclosure, verify_dispute):
        names = set(inspect.signature(fn).parameters)
        assert names.isdisjoint({"id", "note", "expected"})


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_dispute_main_result(case, dispute_api):
    verify_opening, verify_disclosure, verify_dispute, _, _, _ = dispute_api
    pins, held = case["pins"], case["heldReceiptHashes"]
    if case["kind"] == "opening":
        assert_verdict(verify_opening(case["opening"], pins, held), case["expected"], case["id"])
    elif case["kind"] == "disclosure":
        result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], pins, held)
        assert_verdict(result, case["expected"], case["id"])
    else:
        if "retention" in case:
            report = verify_dispute(case["opening"], case["disclosure"], pins, held, case["policy"], case["retention"])
        else:
            report = verify_dispute(case["opening"], case["disclosure"], pins, held, case["policy"])
        assert_report(report, case["expected"], case["id"])


@pytest.mark.parametrize("case", [case for case in CASES if case["kind"] == "opening"], ids=[case["id"] for case in CASES if case["kind"] == "opening"])
def test_opening_chain_report(case, dispute_api):
    _, _, verify_dispute, _, _, _ = dispute_api
    chain = case["chain"]
    report = verify_dispute(case["opening"], chain["disclosure"], case["pins"], case["heldReceiptHashes"], chain["policy"])
    assert_report(report, chain["report"], case["id"] + " chain")


def test_control_table_matches_the_note(dispute_api):
    _, _, _, checks, check_name, claim_refusal = dispute_api
    assert checks == EXPECTED_CLAIMS
    assert len(checks) == 39
    for name in EXPECTED_CLAIMS:
        assert check_name(name) == "ok"
    for name in ("not-a-check", "__proto__", "constructor", "toString"):
        assert check_name(name) == "unknown-check"
    assert claim_refusal("nonce", {"nonce"}, ["totals"]) == "structural-claim"
    assert claim_refusal("amount", set(), ["totals"]) == "claim-not-requested"
    assert claim_refusal("payer", {"payer"}, ["totals"]) == "claim-outside-check"
    assert claim_refusal("payer", {"payer"}, ["receipt-payload"]) is None
    assert claim_refusal("amount", {"amount"}, ["totals"]) is None
    assert claim_refusal("amount", {"amount"}, ["step-8-completeness"]) == "claim-outside-check"
    assert claim_refusal("x402PaymentRef", {"x402PaymentRef"}, ["step-8-completeness"]) is None
    assert claim_refusal("amount", {"amount", "currency", "x402PaymentRef"}, ["step-8-match"]) is None
    assert claim_refusal("x402PaymentRef", {"x402PaymentRef"}, ["ref-sieve"]) is None
    assert claim_refusal("amount", {"amount", "currency", "x402PaymentRef"}, ["repeated-ref"]) is None
    assert claim_refusal("amount", {"amount", "currency", "x402PaymentRef"}, ["boundary"]) is None
    assert claim_refusal("payee", {"payee"}, ["manifest-terms"]) is None
    assert claim_refusal("payee", {"payee"}, ["beneficiary"]) is None
    assert claim_refusal("payee", {"payee"}, ["countersign"]) is None
    assert claim_refusal("x402PaymentRef", {"x402PaymentRef"}, ["duplicate-ref"]) is None
    assert claim_refusal("x402PaymentRef", {"x402PaymentRef"}, ["duplicate-nonce"]) is None
    assert claim_refusal("amount", {"amount"}, ["chain"]) == "claim-outside-check"


def _accepted():
    return copy.deepcopy(BY_ID["disclosure-accepted"])


def test_both_signatures(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    classic = _accepted()
    original = bytes.fromhex(classic["disclosure"]["receipt"]["coseHex"])
    flipped = bytearray(original)
    flipped[-1] ^= 1
    digest = hashlib.sha384(original).digest()
    rebound = hashlib.sha384(bytes(flipped)).digest()
    pq = replace_once(bytes.fromhex(classic["disclosure"]["pqCoseHex"]), digest, rebound)
    classic["disclosure"]["receipt"]["coseHex"] = bytes(flipped).hex()
    classic["disclosure"]["pqCoseHex"] = pq.hex()
    refused = verify_disclosure(classic["disclosure"], classic["opening"], classic["policy"], classic["pins"], classic["heldReceiptHashes"])
    assert (refused.ok, refused.code) == (False, "classic-signature-bad")

    post = _accepted()
    pq_bytes = bytearray(bytes.fromhex(post["disclosure"]["pqCoseHex"]))
    pq_bytes[-1] ^= 1
    post["disclosure"]["pqCoseHex"] = bytes(pq_bytes).hex()
    refused = verify_disclosure(post["disclosure"], post["opening"], post["policy"], post["pins"], post["heldReceiptHashes"])
    assert (refused.ok, refused.code) == (False, "pq-signature-bad")


def test_the_same_payload_under_both_halves(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    raw = bytes.fromhex(case["disclosure"]["pqCoseHex"])
    payload = decode(raw)[2]
    assert isinstance(payload, bytes) and payload
    changed = bytearray(payload)
    changed[0] ^= 1
    case["disclosure"]["pqCoseHex"] = replace_once(raw, payload, bytes(changed)).hex()
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "pq-suite-mismatch")


def test_disclosure_content_type(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    raw = bytes.fromhex(case["disclosure"]["pqCoseHex"])
    other = b"application/cedulon-disclosure-recorX"
    assert len(other) == len(CTY)
    case["disclosure"]["pqCoseHex"] = replace_once(raw, CTY, other).hex()
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "pq-suite-mismatch")


def test_disclosure_classic_content_type(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    raw = bytes.fromhex(case["disclosure"]["receipt"]["coseHex"])
    other = b"application/cedulon-disclosure-recorX"
    assert len(other) == len(CTY)
    case["disclosure"]["receipt"]["coseHex"] = replace_once(raw, CTY, other).hex()
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "pq-suite-mismatch")


def test_claims_and_classic_content_type(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    raw = bytes.fromhex(case["disclosure"]["receipt"]["coseHex"])
    other = b"application/cedulon-disclosure-recorX"
    case["disclosure"]["receipt"]["coseHex"] = replace_once(raw, CTY, other).hex()
    case["disclosure"]["receipt"]["claims"]["disputeId"] += "x"
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "pq-suite-mismatch")


def test_claim_and_pq_extra_digit(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    case["disclosure"]["receipt"]["claims"]["disputeId"] += "x"
    case["disclosure"]["pqCoseHex"] += "0"
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "pq-signature-bad")


def test_extra_member_on_the_accepted_disclosure(dispute_api):
    _, verify_disclosure, verify_dispute, _, _, _ = dispute_api
    case = copy.deepcopy(BY_ID["dispute-accepted"])
    case["disclosure"]["displayName"] = "shown"
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "pq-suite-mismatch")
    report = verify_dispute(
        case["opening"],
        case["disclosure"],
        case["pins"],
        case["heldReceiptHashes"],
        case["policy"],
        case["retention"],
    )
    assert report.ok is False and report.refused == "pq-suite-mismatch"
    assert report.guarantee == "conditional" and report.findings == [] and report.warnings == []


def test_cedulon_pair_binds_the_classic_bytes(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    digest = hashlib.sha384(bytes.fromhex(case["disclosure"]["receipt"]["coseHex"])).digest()
    raw = bytearray(bytes.fromhex(case["disclosure"]["pqCoseHex"]))
    found = raw.find(digest)
    assert found >= 0 and raw.find(digest, found + 1) < 0
    raw[found] ^= 1
    case["disclosure"]["pqCoseHex"] = bytes(raw).hex()
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "pq-suite-mismatch")


def test_configured_key_pair(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    other = BY_ID["unpinned-signer"]["opening"]["publicKeyPem"]
    policy = copy.deepcopy(case["policy"])
    pair = dict(policy["receiptPairs"][0])
    pair["ed25519Spki"] = other
    policy["receiptPairs"] = [pair]
    result = verify_disclosure(case["disclosure"], case["opening"], policy, case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "issuer-key-mismatch")


def test_missing_pq_member_is_dispute_shape(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    del case["disclosure"]["pqCoseHex"]
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "dispute-shape")


def test_opening_hash_binds_the_opening_cose_bytes(dispute_api):
    verify_opening, verify_disclosure, _, _, _, _ = dispute_api
    case = BY_ID["opening-unverified"]
    opening = verify_opening(case["opening"], case["pins"], case["heldReceiptHashes"])
    assert opening.ok
    digest = hashlib.sha256(bytes.fromhex(case["opening"]["coseHex"])).hexdigest()
    assert case["disclosure"]["receipt"]["claims"]["openingHash"] != digest
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "opening-unverified")


def test_retention_binds_the_classic_disclosure_bytes(dispute_api):
    _, verify_disclosure, verify_dispute, _, _, _ = dispute_api
    good = BY_ID["dispute-accepted"]
    digest = hashlib.sha256(bytes.fromhex(good["disclosure"]["receipt"]["coseHex"])).hexdigest()
    assert good["retention"]["claims"]["disclosureHash"] == digest
    bad = BY_ID["retention-record-hash"]
    disclosed = verify_disclosure(bad["disclosure"], bad["opening"], bad["policy"], bad["pins"], bad["heldReceiptHashes"])
    assert disclosed.ok
    report = verify_dispute(bad["opening"], bad["disclosure"], bad["pins"], bad["heldReceiptHashes"], bad["policy"], bad["retention"])
    assert report.ok is False and report.refused == "retention-record-hash"
    assert report.guarantee == "conditional" and report.findings == [] and report.warnings == []


def test_null_retention_is_dispute_shape(dispute_api):
    _, _, verify_dispute, _, _, _ = dispute_api
    case = BY_ID["dispute-accepted"]
    report = verify_dispute(case["opening"], case["disclosure"], case["pins"], case["heldReceiptHashes"], case["policy"], None)
    assert report.ok is False and report.refused == "dispute-shape"
    assert report.guarantee == "conditional" and report.findings == [] and report.warnings == []


def test_unread_claims_are_findings_before_a_later_retention(dispute_api):
    _, _, verify_dispute, _, _, _ = dispute_api
    case = BY_ID["recipient-claims-exceed-check"]
    report = verify_dispute(case["opening"], case["disclosure"], case["pins"], case["heldReceiptHashes"], case["policy"], case["retention"])
    assert report.ok is False and report.guarantee == "unconditional" and not report.refused
    assert sorted(report.findings) == ["recipient-claims-exceed-check", "recipient-claims-exceed-check"]
    assert report.warnings == []


def test_empty_protected_header(dispute_api):
    verify_opening, _, verify_dispute, _, _, _ = dispute_api
    chain = copy.deepcopy(BY_ID["dispute-accepted"])
    opening = copy.deepcopy(chain["opening"])
    opening["coseHex"] = "8441a0a04040"
    opened = verify_opening(opening, chain["pins"], chain["heldReceiptHashes"])
    assert (opened.ok, opened.code) == (False, "cose-protected-header")
    chain["retention"]["coseHex"] = "8441a0a04040"
    report = verify_dispute(chain["opening"], chain["disclosure"], chain["pins"], chain["heldReceiptHashes"], chain["policy"], chain["retention"])
    assert report.ok is False and report.refused == "cose-protected-header"
    assert report.guarantee == "conditional" and report.findings == [] and report.warnings == []


def _pad_hex(text: str, length: int) -> str:
    assert len(text) <= length
    return text + "0" * (length - len(text))


def test_disclosure_hex_length_bounds(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    bound = 131072

    def disclosure_code(record, opening, policy, pins, held):
        result = verify_disclosure(record, opening, policy, pins, held)
        assert result.ok is False
        return result.code

    at_classic = _accepted()
    at_classic["disclosure"]["receipt"]["coseHex"] = _pad_hex(at_classic["disclosure"]["receipt"]["coseHex"], bound)
    assert disclosure_code(at_classic["disclosure"], at_classic["opening"], at_classic["policy"], at_classic["pins"], at_classic["heldReceiptHashes"]) == "pq-suite-mismatch"

    over_classic = _accepted()
    over_classic["disclosure"]["receipt"]["coseHex"] = _pad_hex(over_classic["disclosure"]["receipt"]["coseHex"], bound + 1)
    assert disclosure_code(over_classic["disclosure"], over_classic["opening"], over_classic["policy"], over_classic["pins"], over_classic["heldReceiptHashes"]) == "pq-suite-mismatch"

    at_pq = _accepted()
    at_pq["disclosure"]["receipt"]["coseHex"] = ""
    at_pq["disclosure"]["pqCoseHex"] = _pad_hex(at_pq["disclosure"]["pqCoseHex"], bound)
    assert disclosure_code(at_pq["disclosure"], at_pq["opening"], at_pq["policy"], at_pq["pins"], at_pq["heldReceiptHashes"]) == "pq-suite-mismatch"

    over_pq = _accepted()
    over_pq["disclosure"]["receipt"]["coseHex"] = ""
    over_pq["disclosure"]["pqCoseHex"] = _pad_hex(over_pq["disclosure"]["pqCoseHex"], bound + 1)
    assert disclosure_code(over_pq["disclosure"], over_pq["opening"], over_pq["policy"], over_pq["pins"], over_pq["heldReceiptHashes"]) == "pq-signature-bad"


def _decoder(dispute_api, cose_hex, want):
    verify_opening, _, verify_dispute, _, _, _ = dispute_api
    chain = copy.deepcopy(BY_ID["dispute-accepted"])
    opening = copy.deepcopy(chain["opening"])
    opening["coseHex"] = cose_hex
    opened = verify_opening(opening, chain["pins"], chain["heldReceiptHashes"])
    assert (opened.ok, opened.code) == (False, want)
    chain["retention"]["coseHex"] = cose_hex
    report = verify_dispute(chain["opening"], chain["disclosure"], chain["pins"], chain["heldReceiptHashes"], chain["policy"], chain["retention"])
    assert report.ok is False and report.refused == want
    assert report.guarantee == "conditional" and report.findings == [] and report.warnings == []


def test_cbor_eof_on_opening_and_retention(dispute_api):
    _decoder(dispute_api, "8440a04040", "cbor-eof")


def test_cose_sign1_types_on_opening_and_retention(dispute_api):
    _decoder(dispute_api, "84a0a0f6f6", "cose-sign1-types")


def test_missing_member_and_extra_member(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    del case["disclosure"]["pqCoseHex"]
    case["disclosure"]["displayName"] = "shown"
    result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, "dispute-shape")


WRAPPER_ORDER = [
    ("hybrid 2 and an extra member", {"hybrid": 2}, None, True, "dispute-shape"),
    ("pqCoseHex a number and an extra member", {"pqCoseHex": 7}, None, True, "dispute-shape"),
    ("receipt without signature and an extra member", {}, "drop-signature", True, "dispute-shape"),
    ("empty pqCoseHex", {"pqCoseHex": ""}, None, False, "pq-signature-missing"),
    ("empty pqCoseHex and an extra member", {"pqCoseHex": ""}, None, True, "pq-suite-mismatch"),
    ("claims an array and an extra member", {}, "claims-array", True, "pq-suite-mismatch"),
    ("claims an array", {}, "claims-array", False, "pq-suite-mismatch"),
]


@pytest.mark.parametrize("name,members,body,extra,code", WRAPPER_ORDER, ids=[row[0] for row in WRAPPER_ORDER])
def test_wrapper_shape_before_extra_member(dispute_api, name, members, body, extra, code):
    _, verify_disclosure, _, _, _, _ = dispute_api
    case = _accepted()
    record = case["disclosure"]
    record.update(members)
    if body == "drop-signature":
        del record["receipt"]["signature"]
    if body == "claims-array":
        record["receipt"]["claims"] = []
    if extra:
        record["displayName"] = "shown"
    result = verify_disclosure(record, case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
    assert (result.ok, result.code) == (False, code)


def test_pq_hex_length_counts_utf16_units(dispute_api):
    _, verify_disclosure, _, _, _, _ = dispute_api

    def code(suffix):
        case = _accepted()
        case["disclosure"]["receipt"]["coseHex"] = ""
        case["disclosure"]["pqCoseHex"] = "0" * 131071 + suffix
        result = verify_disclosure(case["disclosure"], case["opening"], case["policy"], case["pins"], case["heldReceiptHashes"])
        assert result.ok is False
        return result.code

    assert code("\u00e9") == "pq-suite-mismatch"
    assert code("\U0001f600") == "pq-signature-bad"


def test_opening_and_retention_hex_length_counts_utf16_units(dispute_api):
    verify_opening, _, verify_dispute, _, _, _ = dispute_api

    def check(cose_hex, want):
        chain = copy.deepcopy(BY_ID["dispute-accepted"])
        opening = copy.deepcopy(chain["opening"])
        opening["coseHex"] = cose_hex
        opened = verify_opening(opening, chain["pins"], chain["heldReceiptHashes"])
        assert (opened.ok, opened.code) == (False, want)
        chain["retention"]["coseHex"] = cose_hex
        report = verify_dispute(chain["opening"], chain["disclosure"], chain["pins"], chain["heldReceiptHashes"], chain["policy"], chain["retention"])
        assert report.ok is False and report.refused == want
        assert report.guarantee == "conditional" and report.findings == [] and report.warnings == []

    check("\U0001f600", "hex-not-hex")
    check("0" * 131071 + "\U0001f600", "cbor-too-large")
