package cedulon

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
		ReceiptPairs []HybridPair `json:"receiptPairs"`
	} `json:"policy"`
	Cases []struct {
		ID        string `json:"id"`
		Note      string `json:"note"`
		Pin       string `json:"pin"`
		Presented any    `json:"presented"`
		Evidence  any    `json:"evidence"`
		Policy    *struct {
			ReceiptPairs []HybridPair `json:"receiptPairs"`
		} `json:"policy"`
		Reference struct {
			OK bool `json:"ok"`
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
		r := VerifyHybridReceipt(c.Evidence, pairs)
		check(t, "hybrid/"+c.ID, r.OK, c.Reference.OK, c.Note+" / "+r.Code+" "+r.Detail)
	}
}
