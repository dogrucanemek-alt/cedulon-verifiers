"""A protected header key that is neither an integer nor text is not a profile label:
it is refused, and it never raises out of the verifier."""

from cedulon_verify.cbor import CborMap
from cedulon_verify.hybrid import PQ_LABELS, _labels_within


def test_other_key_types_are_refused_without_raising():
    for key in (b"\x00", [1], CborMap(()), True, None):
        header = CborMap(((1, -50), (key, 1)))
        assert _labels_within(header, PQ_LABELS) is False, key


def test_profile_labels_are_accepted():
    assert _labels_within(CborMap(((1, -50), ("cedulon-pair", []))), PQ_LABELS) is True
