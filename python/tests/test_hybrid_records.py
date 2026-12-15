"""The 116 hybrid-record cases. A changed expected result fails."""

from pathlib import Path

import pytest

from cedulon_verify.hybrid_records import Outcome, verify_hybrid_record
from cedulon_verify.parse import loads

FILE = loads(Path(__file__).resolve().parents[2].joinpath("vectors", "hybrid-records-v1.json").read_text(encoding="utf-8"))


def pins():
    return {
        name: {"ed25519SpkiPem": item["ed25519SpkiPem"], "mlDsa87SpkiPem": item["mlDsa87SpkiPem"]}
        for name, item in FILE["pins"].items()
    }


def mismatch(got: Outcome, expected: dict) -> str:
    if "ok" in expected:
        if got.report is None:
            return f"expected a report, got {got.code}/{got.detail}"
        report = got.report
        if report.ok != expected["ok"]:
            return f"ok {report.ok} want {expected['ok']} refused {report.refused}"
        if report.guarantee != expected["guarantee"]:
            return f"guarantee {report.guarantee}"
        refused = report.refused or ""
        if "refused" in expected:
            if refused != expected["refused"]:
                return f"refused {refused} want {expected['refused']}"
        elif refused:
            return f"refused {refused} was not in the expected object"
        for key in ("findings", "warnings"):
            got_list = list(getattr(report, key) or [])
            want = list(expected[key])
            if got_list != want:
                return f"{key} {got_list} want {want}"
        return ""
    verdict = expected.get("verdict")
    if verdict not in ("accepted", "refused") or got.report is not None:
        return f"verdict {verdict}"
    if got.ok != (verdict == "accepted"):
        return f"verdict {verdict}, got ok={got.ok} code={got.code} detail={got.detail}"
    if "code" in expected:
        if got.code != expected["code"]:
            return f"code {got.code} want {expected['code']}"
    elif got.code:
        return f"code {got.code} was not in the expected object"
    # A refusal carries detail, including an empty one. An acceptance does not.
    has_detail = not got.ok
    if ("detail" in expected) != has_detail:
        if has_detail:
            return f"detail {got.detail} was not in the expected object"
        return f"detail absent want {expected['detail']}"
    if "detail" in expected and got.detail != expected["detail"]:
        return f"detail {got.detail} want {expected['detail']}"
    return ""


def test_hybrid_records():
    seen = set()
    rows = FILE["cases"]
    assert len(rows) == 116
    named = pins()
    failures = []
    for row in rows:
        assert row["id"] not in seen
        seen.add(row["id"])
        got = verify_hybrid_record(row["kind"], row["evidence"], row["caller"], named)
        reason = mismatch(got, row["expected"])
        if reason:
            failures.append(f"{row['id']}: {reason}")
            if len(failures) >= 12:
                break
    assert not failures, "\n".join(failures)
    assert len(seen) == 116


def test_expected_is_strict():
    accepted = Outcome(True, "", "")
    assert mismatch(accepted, {"verdict": "refused", "code": "pq-signature-missing", "detail": "pq-absent"})
    refused = Outcome(False, "pq-signature-missing", "pq-absent")
    assert mismatch(refused, {"verdict": "accepted"})
    assert mismatch(refused, {"verdict": "refused", "code": "pq-signature-bad", "detail": "pq-absent"})
    assert mismatch(refused, {"verdict": "refused", "code": "pq-signature-missing", "detail": ""})


def test_empty_detail_is_not_a_missing_detail():
    named = pins()
    empty = next(row for row in FILE["cases"] if row["id"] == "dispute-opening/neg-opener")
    assert empty["expected"]["detail"] == ""
    got = verify_hybrid_record(empty["kind"], empty["evidence"], empty["caller"], named)
    missing = {key: value for key, value in empty["expected"].items() if key != "detail"}
    assert mismatch(got, missing), "missing detail matched an empty detail"
    accepted = next(
        row for row in FILE["cases"] if row["expected"].get("verdict") == "accepted" and "detail" not in row["expected"]
    )
    got_ok = verify_hybrid_record(accepted["kind"], accepted["evidence"], accepted["caller"], named)
    added = dict(accepted["expected"])
    added["detail"] = ""
    assert mismatch(got_ok, added), "an empty detail matched a missing detail"


def test_unknown_member_order():
    doc = loads(
        Path(__file__).resolve().parents[2].joinpath("vectors", "hybrid-records-unknown-order.json").read_text(encoding="utf-8")
    )
    named = {
        name: {"ed25519SpkiPem": item["ed25519SpkiPem"], "mlDsa87SpkiPem": item["mlDsa87SpkiPem"]}
        for name, item in doc["pins"].items()
    }
    failures = []
    for row in doc["cases"]:
        got = verify_hybrid_record(row["kind"], row["evidence"], row["caller"], named)
        reason = mismatch(got, row["expected"])
        if reason:
            failures.append(f"{row['id']}: {reason}")
    assert not failures, "\n".join(failures)
