package cedulon

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func loadHybridRecords(t *testing.T) map[string]any {
	t.Helper()
	return loadHybridRecordFile(t, "hybrid-records-v1.json")
}

func loadHybridRecordFile(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	file, err := DecodeOrdered(raw)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func hybridRecordPins(file map[string]any) map[string]HybridPair {
	out := map[string]HybridPair{}
	pinsObj, ok := asMap(file["pins"])
	if !ok {
		panic("hybrid record pins")
	}
	for name, item := range pinsObj {
		pin, ok := asMap(item)
		if !ok {
			panic("hybrid record pin")
		}
		out[name] = HybridPair{
			Ed25519Spki: pin["ed25519SpkiPem"].(string),
			MLDSA87Spki: pin["mlDsa87SpkiPem"].(string),
		}
	}
	return out
}

func TestHybridRecords(t *testing.T) {
	file := loadHybridRecords(t)
	pins := hybridRecordPins(file)
	cases := file["cases"].([]any)
	if len(cases) != 116 {
		t.Fatalf("cases: %d", len(cases))
	}
	seen := map[string]bool{}
	failures := 0
	for _, item := range cases {
		row, ok := asMap(item)
		if !ok {
			t.Fatal("row")
		}
		id := row["id"].(string)
		if seen[id] {
			t.Errorf("duplicate %s", id)
		}
		seen[id] = true
		evidence, ok := asMap(row["evidence"])
		if !ok {
			t.Fatalf("%s evidence", id)
		}
		caller, ok := asMap(row["caller"])
		if !ok {
			t.Fatalf("%s caller", id)
		}
		expected, ok := asMap(row["expected"])
		if !ok {
			t.Fatalf("%s expected", id)
		}
		got := VerifyHybridRecord(row["kind"].(string), evidence, caller, pins)
		if reason := hybridRecordMismatch(got, expected); reason != "" {
			t.Errorf("%s: %s", id, reason)
			failures++
			if failures >= 12 {
				t.Fatal("stopping after 12 mismatches")
			}
		}
	}
	if len(seen) != 116 {
		t.Fatalf("unique ids: %d", len(seen))
	}
}

// A changed expected object must not compare equal. The file itself is left as generated.
func TestHybridRecordExpectedIsStrict(t *testing.T) {
	accepted := HybridRecordOutcome{Result: HybridResult{OK: true}}
	if hybridRecordMismatch(accepted, map[string]any{"verdict": "refused", "code": "pq-signature-missing", "detail": "pq-absent"}) == "" {
		t.Fatal("a refused expected matched an acceptance")
	}
	refused := HybridRecordOutcome{Result: fail("pq-signature-missing", "pq-absent")}
	if hybridRecordMismatch(refused, map[string]any{"verdict": "accepted"}) == "" {
		t.Fatal("an accepted expected matched a refusal")
	}
	if hybridRecordMismatch(refused, map[string]any{"verdict": "refused", "code": "pq-signature-bad", "detail": "pq-absent"}) == "" {
		t.Fatal("a different code matched")
	}
	if hybridRecordMismatch(refused, map[string]any{"verdict": "refused", "code": "pq-signature-missing", "detail": ""}) == "" {
		t.Fatal("an empty detail matched pq-absent")
	}
	report := HybridRecordOutcome{HasReport: true, Report: DisputeReport{
		OK: true, Guarantee: "unconditional", Findings: []string{}, Warnings: []string{},
	}}
	changed := map[string]any{
		"ok": true, "guarantee": "conditional", "findings": []any{}, "warnings": []any{},
	}
	if hybridRecordMismatch(report, changed) == "" {
		t.Fatal("a changed guarantee matched")
	}
}

func TestEmptyDetailIsNotAMissingDetail(t *testing.T) {
	file := loadHybridRecords(t)
	pins := hybridRecordPins(file)
	var empty, accepted map[string]any
	for _, item := range file["cases"].([]any) {
		row, ok := asMap(item)
		if !ok {
			t.Fatal("row")
		}
		if row["id"] == "dispute-opening/neg-opener" {
			empty = row
		}
		expected, ok := asMap(row["expected"])
		if !ok {
			t.Fatal("expected")
		}
		if accepted == nil && expected["verdict"] == "accepted" {
			if _, present := expected["detail"]; !present {
				accepted = row
			}
		}
	}
	if empty == nil || accepted == nil {
		t.Fatal("fixtures")
	}
	expected, ok := asMap(empty["expected"])
	if !ok || expected["detail"] != "" {
		t.Fatalf("detail %v", expected["detail"])
	}
	evidence, ok := asMap(empty["evidence"])
	if !ok {
		t.Fatal("evidence")
	}
	caller, ok := asMap(empty["caller"])
	if !ok {
		t.Fatal("caller")
	}
	got := VerifyHybridRecord(empty["kind"].(string), evidence, caller, pins)
	missing := map[string]any{}
	for key, value := range expected {
		if key != "detail" {
			missing[key] = value
		}
	}
	if hybridRecordMismatch(got, missing) == "" {
		t.Fatal("missing detail matched an empty detail")
	}
	acceptedEvidence, ok := asMap(accepted["evidence"])
	if !ok {
		t.Fatal("evidence")
	}
	acceptedCaller, ok := asMap(accepted["caller"])
	if !ok {
		t.Fatal("caller")
	}
	acceptedExpected, ok := asMap(accepted["expected"])
	if !ok {
		t.Fatal("expected")
	}
	gotOK := VerifyHybridRecord(accepted["kind"].(string), acceptedEvidence, acceptedCaller, pins)
	added := map[string]any{}
	for key, value := range acceptedExpected {
		added[key] = value
	}
	added["detail"] = ""
	if hybridRecordMismatch(gotOK, added) == "" {
		t.Fatal("an empty detail matched a missing detail")
	}
}

func TestUnknownMemberOrder(t *testing.T) {
	file := loadHybridRecordFile(t, "hybrid-records-unknown-order.json")
	pins := hybridRecordPins(file)
	cases := file["cases"].([]any)
	if len(cases) != 2 {
		t.Fatalf("cases: %d", len(cases))
	}
	for _, item := range cases {
		row, ok := asMap(item)
		if !ok {
			t.Fatal("row")
		}
		evidence, ok := asMap(row["evidence"])
		if !ok {
			t.Fatal("evidence")
		}
		caller, ok := asMap(row["caller"])
		if !ok {
			t.Fatal("caller")
		}
		expected, ok := asMap(row["expected"])
		if !ok {
			t.Fatal("expected")
		}
		got := VerifyHybridRecord(row["kind"].(string), evidence, caller, pins)
		if reason := hybridRecordMismatch(got, expected); reason != "" {
			t.Errorf("%s: %s", row["id"], reason)
		}
	}
}

func hybridRecordMismatch(got HybridRecordOutcome, expected map[string]any) string {
	if _, report := expected["ok"]; report {
		if !got.HasReport {
			return "expected a dispute report, got " + got.Result.Code + "/" + got.Result.Detail
		}
		return reportMismatch(got.Report, expected)
	}
	if got.HasReport {
		return "unexpected dispute report"
	}
	verdict, _ := expected["verdict"].(string)
	if verdict != "accepted" && verdict != "refused" {
		return "expected verdict " + verdict
	}
	if got.Result.OK != (verdict == "accepted") {
		return fmt.Sprintf("verdict %s, got ok=%v code=%s detail=%s", verdict, got.Result.OK, got.Result.Code, got.Result.Detail)
	}
	if reason := textField(expected, "code", got.Result.Code); reason != "" {
		return reason
	}
	if reason := detailField(expected, got.Result); reason != "" {
		return reason
	}
	return ""
}

// A refusal carries detail, including an empty one. An acceptance does not.
// The two are different results even when the text is empty.
func detailField(expected map[string]any, got HybridResult) string {
	want, present := expected["detail"]
	has := !got.OK
	if present != has {
		if has {
			return "detail " + got.Detail + " was not in the expected object"
		}
		text, _ := want.(string)
		return "detail absent want " + text
	}
	if !present {
		return ""
	}
	text, _ := want.(string)
	if got.Detail != text {
		return "detail " + got.Detail + " want " + text
	}
	return ""
}

func textField(expected map[string]any, key, got string) string {
	want, present := expected[key]
	if !present {
		if got != "" {
			return key + " " + got + " was not in the expected object"
		}
		return ""
	}
	text, _ := want.(string)
	if got != text {
		return key + " " + got + " want " + text
	}
	return ""
}

func reportMismatch(got DisputeReport, expected map[string]any) string {
	ok, _ := expected["ok"].(bool)
	if got.OK != ok {
		return fmt.Sprintf("ok %v want %v refused %s", got.OK, ok, got.Refused)
	}
	guarantee, _ := expected["guarantee"].(string)
	if got.Guarantee != guarantee {
		return "guarantee " + got.Guarantee + " want " + guarantee
	}
	if reason := textField(expected, "refused", got.Refused); reason != "" {
		return reason
	}
	if reason := listField(expected, "findings", got.Findings); reason != "" {
		return reason
	}
	if reason := listField(expected, "warnings", got.Warnings); reason != "" {
		return reason
	}
	return ""
}

func listField(expected map[string]any, key string, got []string) string {
	raw, present := expected[key]
	if !present {
		return "missing " + key
	}
	list, ok := raw.([]any)
	if !ok {
		return key + " is not a list"
	}
	if len(list) != len(got) {
		return fmt.Sprintf("%s %v want %v", key, got, list)
	}
	for i, item := range list {
		if item.(string) != got[i] {
			return fmt.Sprintf("%s %v want %v", key, got, list)
		}
	}
	return ""
}
