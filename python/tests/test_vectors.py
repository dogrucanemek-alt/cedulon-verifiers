"""The shared vectors: this verifier's verdict must equal the reference verdict on every case,
except the splits listed below, each of which must still be a split (so a fix on either side shows)."""

import json
import sys
from pathlib import Path

import pytest

from cedulon_verify import loads, verify_receipt
from cedulon_verify.checkpoint import verify_checkpoint
from cedulon_verify.hybrid import verify_hybrid

VECTOR_DIR = Path(__file__).resolve().parents[2] / "vectors"

# Cases where the posted drafts and the reference implementation disagree.
# The reference (0.21.x) knows checkpoint labels -70108..-70110 (retentionUntilMs,
# disputePeriodMs, countAudience). No posted draft defines them: checkpoint-02
# says a further signed label is ignored, so this verifier ignores them, and a
# presented `claims` member no table names makes the claims differ. (Where the
# reference refuses an unknown countAudience, both refuse, for different reasons.)
KNOWN_SPLITS = {
    ("checkpoints", "optional-retention"): "reference accepts presented retentionUntilMs/disputePeriodMs; no posted draft names them",
    ("checkpoints", "optional-audience-public"): "reference accepts a presented countAudience; no posted draft names it",
    ("checkpoints", "optional-audience-unknown-unpresented"): "reference refuses a signed label checkpoint-02 says is ignored",
    ("checkpoints", "optional-retention-unpresented"): "reference refuses a signed label checkpoint-02 says is ignored",
}

SETS = {
    "receipts": (loads((VECTOR_DIR / "receipts-v1.json").read_text(encoding="utf-8")), verify_receipt),
    "checkpoints": (loads((VECTOR_DIR / "checkpoints-v1.json").read_text(encoding="utf-8")), verify_checkpoint),
}
PARAMS = [(name, case) for name, (data, _) in SETS.items() for case in data["cases"]]


@pytest.mark.parametrize("kind,case", PARAMS, ids=[f"{k}/{c['id']}" for k, c in PARAMS])
def test_same_verdict_as_the_reference(kind, case):
    data, verify = SETS[kind]
    result = verify(case["presented"], data["keys"][case["pin"]])
    reference = case["reference"]["ok"]
    split = KNOWN_SPLITS.get((kind, case["id"]))
    if split is not None:
        assert result.ok != reference, f"{kind}/{case['id']} is no longer a split: {split}"
        return
    assert result.ok == reference, f"{kind}/{case['id']}: {case['note']} (this verifier: {result.reason})"
    if kind == "receipts" and reference:
        names = set(data["findingNames"])
        got = sorted(f for f in result.findings if f in names)
        assert got == sorted(case["reference"]["findings"]), f"receipts/{case['id']} findings: {got} vs {case['reference']['findings']}"


HYBRID = loads((VECTOR_DIR / "hybrid-v1.json").read_text(encoding="utf-8"))
ERASURE = loads((VECTOR_DIR / "erasure-v1.json").read_text(encoding="utf-8"))


def test_loads_reads_an_integer_the_json_module_stops_at():
    text = (VECTOR_DIR / "receipts-v1.json").read_text(encoding="utf-8")
    before = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(4300)  # the interpreter's default
    try:
        with pytest.raises(ValueError):
            json.loads(text)
        case = next(c for c in loads(text)["cases"] if c["id"] == "presented-unread-member-huge-integer")
    finally:
        sys.set_int_max_str_digits(before)
    assert case["presented"]["extra"] == float("inf")


def test_loads_refuses_a_second_json_text():
    with pytest.raises(ValueError):
        loads('{"x":1} {}')


@pytest.mark.parametrize("word", ["NaN", "Infinity", "-Infinity"])
def test_loads_refuses_words_that_are_not_json(word):
    assert json.loads('{"x":%s}' % word)["x"] != 0
    with pytest.raises(ValueError):
        loads('{"x":%s}' % word)


def test_missing_pair_list_is_a_refusal_not_an_exception():
    honest = HYBRID["cases"][0]["evidence"]
    result = verify_hybrid(honest, None, "receipt")
    assert (result.ok, result.code, result.detail) == (False, "hybrid-pin-invalid", "pair-missing")


@pytest.mark.parametrize("case", HYBRID["cases"], ids=[c["id"] for c in HYBRID["cases"]])
def test_hybrid_same_verdict_as_the_reference(case):
    policy = case.get("policy", HYBRID["policy"])
    result = verify_hybrid(case["evidence"], policy["receiptPairs"], "receipt")
    ref = case["reference"]
    got = f"this verifier: {result.code} {result.detail}; reference: {ref.get('code')} {ref.get('detail')}"
    assert result.ok == ref["ok"], f"hybrid/{case['id']}: {case['note']} ({got})"
    if not ref["ok"]:
        # The first failing step: the code always, the detail when pq-hybrid-01 names it.
        assert result.code == ref["code"], f"hybrid/{case['id']}: {got}"
        if ref["detail"] in HYBRID["draftNamedDetails"]:
            assert result.detail == ref["detail"], f"hybrid/{case['id']}: {got}"


@pytest.mark.parametrize("case", ERASURE["cases"], ids=[c["id"] for c in ERASURE["cases"]])
def test_erasure_same_verdict_as_the_reference(case):
    from cedulon_verify.erasure import verify

    pins = case["pins"] if "pins" in case else ERASURE["keys"]["issuerPins"]
    policy = case["policy"] if "policy" in case else ERASURE["policy"]
    result = verify(case["evidence"], pins, policy)
    ref = case["reference"]
    got = f"this verifier: {result.code}; reference: {ref.get('code')}"
    assert result.ok == ref["ok"], f"erasure/{case['id']}: {case['note']} ({got})"
    if not ref["ok"]:
        assert result.code == ref["code"], f"erasure/{case['id']}: {got}"


CBOR = json.loads((VECTOR_DIR / "cbor-v1.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CBOR["cases"], ids=[c["id"] for c in CBOR["cases"]])
def test_cbor_same_result_as_the_reference(case):
    from cedulon_verify.cbor import Refusal, decode

    ref = case["reference"]
    try:
        decode(bytes.fromhex(case["hex"]))
        got = None
    except Refusal as refusal:
        got = refusal.name
    assert (got is None) == ref["ok"], f"cbor/{case['id']}: this decoder {got}, reference {ref}"
    if not ref["ok"]:
        assert got == ref["name"], f"cbor/{case['id']}: this decoder {got}, reference {ref['name']}"
