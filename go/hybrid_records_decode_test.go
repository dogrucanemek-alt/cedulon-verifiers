package cedulon_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cedulon "github.com/dogrucanemek-alt/cedulon-verifiers/go"
)

// A caller outside the package decodes each object with DecodeOrdered and gets
// the reference's first unknown member; the raw text keeps the order.
func TestDecodeOrderedFromOutsideThePackage(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "hybrid-records-unknown-order.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Pins map[string]struct {
			Ed25519SpkiPem string `json:"ed25519SpkiPem"`
			MLDSA87SpkiPem string `json:"mlDsa87SpkiPem"`
		} `json:"pins"`
		Cases []struct {
			ID       string          `json:"id"`
			Kind     string          `json:"kind"`
			Evidence json.RawMessage `json:"evidence"`
			Caller   json.RawMessage `json:"caller"`
			Expected struct {
				Detail string `json:"detail"`
			} `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	pins := map[string]cedulon.HybridPair{}
	for name, p := range file.Pins {
		pins[name] = cedulon.HybridPair{Ed25519Spki: p.Ed25519SpkiPem, MLDSA87Spki: p.MLDSA87SpkiPem}
	}
	if len(file.Cases) != 2 {
		t.Fatalf("cases: %d", len(file.Cases))
	}
	for _, c := range file.Cases {
		evidence, err := cedulon.DecodeOrdered(c.Evidence)
		if err != nil {
			t.Fatalf("%s evidence: %v", c.ID, err)
		}
		caller, err := cedulon.DecodeOrdered(c.Caller)
		if err != nil {
			t.Fatalf("%s caller: %v", c.ID, err)
		}
		got := cedulon.VerifyHybridRecord(c.Kind, evidence, caller, pins)
		if got.Result.OK || got.Result.Detail != c.Expected.Detail {
			t.Errorf("%s: got ok=%v detail=%q, want detail %q", c.ID, got.Result.OK, got.Result.Detail, c.Expected.Detail)
		}
	}
	if _, err := cedulon.DecodeOrdered([]byte(`[1]`)); err == nil {
		t.Error("a JSON array is not an object")
	}
	if _, err := cedulon.DecodeOrdered([]byte(`{"a":1} {}`)); err == nil {
		t.Error("a second value after the object")
	}
}

// Nesting is bounded: the deepest accepted object has MaxDecodeDepth levels,
// and one more level is refused without reading further.
func TestDecodeOrderedDepth(t *testing.T) {
	nested := func(levels int) []byte {
		s := strings.Repeat(`{"a":`, levels-1) + `{}` + strings.Repeat(`}`, levels-1)
		return []byte(s)
	}
	if _, err := cedulon.DecodeOrdered(nested(cedulon.MaxDecodeDepth)); err != nil {
		t.Fatalf("%d levels: %v", cedulon.MaxDecodeDepth, err)
	}
	if _, err := cedulon.DecodeOrdered(nested(cedulon.MaxDecodeDepth + 1)); err == nil {
		t.Fatalf("%d levels decoded", cedulon.MaxDecodeDepth+1)
	}
	deep := []byte(`{"a":` + strings.Repeat(`[`, 200000) + strings.Repeat(`]`, 200000) + `}`)
	if _, err := cedulon.DecodeOrdered(deep); err == nil {
		t.Fatal("200000 nested arrays decoded")
	}
}
