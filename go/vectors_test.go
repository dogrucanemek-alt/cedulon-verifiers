package cedulon

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Splits between the posted drafts and the reference, recorded with the reason (see the Python tests).
var knownSplits = map[string]string{
	"checkpoints/optional-retention":                    "no posted draft names retentionUntilMs or disputePeriodMs",
	"checkpoints/optional-audience-public":              "no posted draft names countAudience",
	"checkpoints/optional-audience-unknown-unpresented": "the reference refuses a signed label checkpoint-02 ignores",
	"checkpoints/optional-retention-unpresented":        "the reference refuses a signed label checkpoint-02 ignores",
}

type vectorFile struct {
	Keys   map[string]any `json:"keys"`
	Policy struct {
		ReceiptPairs any `json:"receiptPairs"`
	} `json:"policy"`
	DraftNamedDetails []string `json:"draftNamedDetails"`
	FindingNames      []string `json:"findingNames"`
	Cases             []struct {
		ID        string `json:"id"`
		Note      string `json:"note"`
		Pin       string `json:"pin"`
		Presented any    `json:"presented"`
		Evidence  any    `json:"evidence"`
		Policy    *struct {
			ReceiptPairs any `json:"receiptPairs"`
		} `json:"policy"`
		Reference struct {
			OK       bool     `json:"ok"`
			Code     string   `json:"code"`
			Detail   string   `json:"detail"`
			Findings []string `json:"findings"`
		} `json:"reference"`
	} `json:"cases"`
}

func load(t *testing.T, name string) vectorFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var f vectorFile
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	return f
}

func check(t *testing.T, id string, got, want bool, why string) {
	t.Helper()
	if split, ok := knownSplits[id]; ok {
		if got == want {
			t.Errorf("%s is no longer a split: %s", id, split)
		}
		return
	}
	if got != want {
		t.Errorf("%s: this verifier %v, reference %v (%s)", id, got, want, why)
	}
}

func TestReceiptVectors(t *testing.T) {
	f := load(t, "receipts-v1.json")
	for _, c := range f.Cases {
		r := VerifyReceipt(c.Presented, f.Keys[c.Pin].(string))
		check(t, "receipts/"+c.ID, r.OK, c.Reference.OK, c.Note+" / "+r.Reason)
		if !r.OK || !c.Reference.OK {
			continue
		}
		// Beside a receipt that verifies, the findings among the reference-derived names.
		names := map[string]bool{}
		for _, n := range f.FindingNames {
			names[n] = true
		}
		var got []string
		for _, x := range ReceiptFindings(r.Claims) {
			if names[x] {
				got = append(got, x)
			}
		}
		if strings.Join(got, ",") != strings.Join(c.Reference.Findings, ",") {
			t.Errorf("receipts/%s findings: %v vs %v", c.ID, got, c.Reference.Findings)
		}
	}
	if len(f.FindingNames) == 0 {
		t.Error("the receipt vectors name no findings")
	}
}

func TestCheckpointVectors(t *testing.T) {
	f := load(t, "checkpoints-v1.json")
	for _, c := range f.Cases {
		r := VerifyCheckpoint(c.Presented, f.Keys[c.Pin].(string))
		check(t, "checkpoints/"+c.ID, r.OK, c.Reference.OK, c.Note+" / "+r.Reason)
	}
}

func TestHybridVectors(t *testing.T) {
	f := load(t, "hybrid-v1.json")
	for _, c := range f.Cases {
		pairs := f.Policy.ReceiptPairs
		if c.Policy != nil {
			pairs = c.Policy.ReceiptPairs
		}
		r := VerifyHybridReceiptJSON(c.Evidence, pairs)
		got := "this verifier: " + r.Code + " " + r.Detail + "; reference: " + c.Reference.Code + " " + c.Reference.Detail
		check(t, "hybrid/"+c.ID, r.OK, c.Reference.OK, c.Note+" / "+got)
		if c.Reference.OK {
			continue
		}
		// The first failing step: the code always, the detail when pq-hybrid-01 names it.
		if r.Code != c.Reference.Code {
			t.Errorf("hybrid/%s code: %s", c.ID, got)
		}
		for _, d := range f.DraftNamedDetails {
			if d == c.Reference.Detail && r.Detail != d {
				t.Errorf("hybrid/%s detail: %s", c.ID, got)
			}
		}
	}
	if len(f.DraftNamedDetails) == 0 {
		t.Error("the vectors name no draft details")
	}
}

func TestErasureVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "erasure-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var f map[string]any
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	cases, _ := f["cases"].([]any)
	if len(cases) == 0 {
		t.Fatal("no erasure cases")
	}
	for _, item := range cases {
		c := item.(map[string]any)
		id := c["id"].(string)
		pins := f["keys"].(map[string]any)["issuerPins"]
		if _, ok := c["pins"]; ok {
			pins = c["pins"]
		}
		policy := f["policy"]
		if _, ok := c["policy"]; ok {
			policy = c["policy"]
		}
		r := Verify(c["evidence"], pins, policy)
		ref := c["reference"].(map[string]any)
		want := ref["ok"].(bool)
		if r.OK != want {
			t.Errorf("erasure/%s: this verifier %v %s, reference %v (%s)", id, r.OK, r.Code, want, c["note"])
		}
		if want {
			continue
		}
		if r.Code != ref["code"] {
			t.Errorf("erasure/%s code: %s, reference %s", id, r.Code, ref["code"])
		}
	}
}

func TestMissingPairListIsARefusal(t *testing.T) {
	f := load(t, "hybrid-v1.json")
	r := VerifyHybridReceiptJSON(f.Cases[0].Evidence, nil)
	if r.OK || r.Code != "hybrid-pin-invalid" || r.Detail != "pair-missing" {
		t.Errorf("missing pair list: %+v", r)
	}
	if r := VerifyHybridReceipt(f.Cases[0].Evidence, nil); r.Code != "hybrid-pin-invalid" || r.Detail != "pair-missing" {
		t.Errorf("nil pair list: %+v", r)
	}
}

func TestCBORVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "cbor-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			ID        string `json:"id"`
			Hex       string `json:"hex"`
			Reference struct {
				OK   bool   `json:"ok"`
				Name string `json:"name"`
			} `json:"reference"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("no cbor cases")
	}
	for _, c := range f.Cases {
		data, err := hex.DecodeString(c.Hex)
		if err != nil {
			t.Fatal(err)
		}
		_, derr := Decode(data)
		got := ""
		if derr != nil {
			got = reason(derr)
		}
		if (derr == nil) != c.Reference.OK || (!c.Reference.OK && got != c.Reference.Name) {
			t.Errorf("cbor/%s: this decoder %q, reference ok=%v %q", c.ID, got, c.Reference.OK, c.Reference.Name)
		}
	}
}
