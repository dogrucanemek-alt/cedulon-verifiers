"""The shared receipt vectors: this verifier's verdict must equal the reference verdict on every case."""

import json
from pathlib import Path

import pytest

from cedulon_verify import verify_receipt

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "receipts-v1.json"
DATA = json.loads(VECTORS.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", DATA["cases"], ids=[c["id"] for c in DATA["cases"]])
def test_same_verdict_as_the_reference(case):
    pin = DATA["keys"][case["pin"]]
    result = verify_receipt(case["presented"], pin)
    assert result.ok == case["reference"]["ok"], f"{case['id']}: {case['note']} (this verifier: {result.reason})"
