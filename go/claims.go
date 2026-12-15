package cedulon

import (
	"encoding/json"
	"errors"
	"regexp"
)

var (
	amountRE = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	hashRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var receiptLabels = []struct {
	name  string
	label int64
}{
	{"payer", -70001}, {"payee", -70002}, {"amount", -70003}, {"currency", -70004},
	{"policyHash", -70005}, {"manifestHash", -70006}, {"noManifest", -70007}, {"x402PaymentRef", -70008},
	{"timestampMs", -70009}, {"nonce", -70010}, {"prevReceiptHash", -70011}, {"outcome", -70012},
}

var checkpointLabels = []struct {
	name  string
	label int64
}{
	{"epoch", -70101}, {"startMs", -70102}, {"endMs", -70103}, {"receiptCount", -70104},
	{"chainHeadHash", -70105}, {"totals", -70106}, {"prevCheckpointHash", -70107},
}

// DecodeReceiptClaims returns the twelve receipt claims with their types, or why they do not verify.
func DecodeReceiptClaims(payload []byte) (map[string]any, error) {
	v, err := Decode(payload)
	if err != nil {
		return nil, err
	}
	m, ok := v.(Map)
	if !ok {
		return nil, Refusal("cbor-not-map")
	}
	out := map[string]any{}
	for _, l := range receiptLabels {
		val, present := m.Get(l.label)
		if !present {
			return nil, errors.New("missing-" + l.name)
		}
		out[l.name] = val
	}
	for _, n := range []string{"payer", "payee", "amount", "currency", "nonce", "outcome", "policyHash"} {
		if _, ok := out[n].(string); !ok {
			return nil, errors.New("malformed-" + n)
		}
	}
	for _, n := range []string{"manifestHash", "x402PaymentRef", "prevReceiptHash"} {
		if out[n] != nil {
			if _, ok := out[n].(string); !ok {
				return nil, errors.New("malformed-" + n)
			}
		}
	}
	noManifest, ok := out["noManifest"].(bool)
	if !ok {
		return nil, errors.New("malformed-noManifest")
	}
	if ts, ok := out["timestampMs"].(int64); !ok || ts < 0 {
		return nil, errors.New("malformed-timestampMs")
	}
	if noManifest != (out["manifestHash"] == nil) {
		return nil, errors.New("no-manifest-mismatch")
	}
	if o := out["outcome"].(string); o != "settled" && o != "aborted" {
		return nil, errors.New("malformed-outcome")
	}
	if len(out["nonce"].(string)) < 16 {
		return nil, errors.New("nonce-too-short")
	}
	return out, nil
}

// ReceiptFindings are audit findings a verified receipt can still carry.
func ReceiptFindings(c map[string]any) []string {
	var f []string
	if !amountRE.MatchString(c["amount"].(string)) {
		f = append(f, "malformed-amount")
	}
	if !hashRE.MatchString(c["policyHash"].(string)) {
		f = append(f, "malformed-policy-hash")
	}
	for n, code := range map[string]string{"manifestHash": "malformed-manifest-hash", "prevReceiptHash": "malformed-prev-receipt-hash"} {
		if s, ok := c[n].(string); ok && !hashRE.MatchString(s) {
			f = append(f, code)
		}
	}
	if c["outcome"] == "settled" && c["x402PaymentRef"] == nil {
		f = append(f, "settled-without-ref")
	}
	return f
}

// DecodeCheckpointClaims returns the seven checkpoint claims; a further label is ignored.
func DecodeCheckpointClaims(payload []byte) (map[string]any, error) {
	v, err := Decode(payload)
	if err != nil {
		return nil, err
	}
	m, ok := v.(Map)
	if !ok {
		return nil, Refusal("cbor-not-map")
	}
	out := map[string]any{}
	for _, l := range checkpointLabels {
		val, present := m.Get(l.label)
		if !present {
			return nil, errors.New("missing-" + l.name)
		}
		out[l.name] = val
	}
	for _, n := range []string{"epoch", "startMs", "endMs", "receiptCount"} {
		if x, ok := out[n].(int64); !ok || x < 0 {
			return nil, errors.New("malformed-" + n)
		}
	}
	for _, n := range []string{"chainHeadHash", "prevCheckpointHash"} {
		if out[n] != nil {
			if s, ok := out[n].(string); !ok || !hashRE.MatchString(s) {
				return nil, errors.New("malformed-" + n)
			}
		}
	}
	if out["totals"] != nil {
		tm, ok := out["totals"].(Map)
		if !ok {
			return nil, errors.New("malformed-totals")
		}
		totals := map[string]any{}
		for _, p := range tm {
			k, ok1 := p.Key.(string)
			v, ok2 := p.Value.(string)
			if !ok1 || !ok2 {
				return nil, errors.New("malformed-totals")
			}
			totals[k] = v
		}
		out["totals"] = totals
	}
	return out, nil
}

// SameJSON compares a presented JSON value (decoded with UseNumber) with a decoded claim value.
func SameJSON(presented, decoded any) bool {
	switch d := decoded.(type) {
	case nil:
		return presented == nil
	case bool:
		p, ok := presented.(bool)
		return ok && p == d
	case string:
		p, ok := presented.(string)
		return ok && p == d
	case int64:
		p, ok := presented.(json.Number)
		return ok && sameNumber(p, d)
	case *ord:
		if d == nil {
			return false
		}
		return SameJSON(presented, d.m)
	case map[string]any:
		p, ok := asMap(presented)
		if !ok || len(p) != len(d) {
			return false
		}
		for k, dv := range d {
			pv, present := p[k]
			if !present || !SameJSON(pv, dv) {
				return false
			}
		}
		return true
	}
	return false
}
