"""The shared vectors: this verifier's verdict must equal the reference verdict on every case,
except the splits listed below, each of which must still be a split (so a fix on either side shows)."""

import json
from pathlib import Path

import pytest

from cedulon_verify import verify_receipt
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
    "receipts": (json.loads((VECTOR_DIR / "receipts-v1.json").read_text(encoding="utf-8")), verify_receipt),
    "checkpoints": (json.loads((VECTOR_DIR / "checkpoints-v1.json").read_text(encoding="utf-8")), verify_checkpoint),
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


HYBRID = json.loads((VECTOR_DIR / "hybrid-v1.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", HYBRID["cases"], ids=[c["id"] for c in HYBRID["cases"]])
def test_hybrid_same_verdict_as_the_reference(case):
    policy = case.get("policy", HYBRID["policy"])
    result = verify_hybrid(case["evidence"], policy["receiptPairs"], "receipt")
    assert result.ok == case["reference"]["ok"], f"hybrid/{case['id']}: {case['note']} (this verifier: {result.code} {result.detail})"
