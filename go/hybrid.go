package cedulon

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/json"
)

// HybridPair is one configured key pair of a role.
type HybridPair struct {
	Ed25519Spki string `json:"ed25519Spki"`
	MLDSA87Spki string `json:"mlDsa87Spki"`
}

// HybridResult is the evidence verdict; a refusal carries a code and a detail naming it.
type HybridResult struct {
	OK     bool
	Code   string
	Detail string
}

const (
	pairLabel = "cedulon-pair"
	hexMax    = 131072
	pairsMax  = 32
)

type pin struct{ ed, pq []byte }

// checkPins checks the configured list as a whole before any evidence is read (pq-hybrid-01, Policy):
// 1 to 32 entries, each value a public value carrying the canonical SPKI of its algorithm, and no
// two different DERs of one algorithm sharing a kid. No key is imported here. Details the draft
// does not name are this verifier's own.
func checkPins(pairs []HybridPair) ([]pin, *HybridResult) {
	if pairs == nil {
		r := fail("hybrid-pin-invalid", "pair-missing")
		return nil, &r
	}
	if len(pairs) < 1 || len(pairs) > pairsMax {
		r := fail("hybrid-pin-invalid", "pin-count")
		return nil, &r
	}
	pins := make([]pin, 0, len(pairs))
	kids := [2]map[string]string{{}, {}}
	for _, p := range pairs {
		ed, err1 := publicValueDER(p.Ed25519Spki)
		pq, err2 := publicValueDER(p.MLDSA87Spki)
		if err1 != nil || err2 != nil {
			r := fail("hybrid-pin-invalid", "pin-encoding")
			return nil, &r
		}
		if !canonicalSPKI(ed, false) || !canonicalSPKI(pq, true) {
			r := fail("hybrid-pin-invalid", "pin-der")
			return nil, &r
		}
		for i, der := range [][]byte{ed, pq} {
			k := string(kidOf(der))
			if prev, seen := kids[i][k]; seen && prev != string(der) {
				r := fail("hybrid-pin-invalid", "kid-ambiguous")
				return nil, &r
			}
			kids[i][k] = string(der)
		}
		pins = append(pins, pin{ed, pq})
	}
	return pins, nil
}

// VerifyHybridReceiptJSON verifies hybrid receipt evidence against a pair list given as decoded
// JSON. Each entry must be an object with exactly the text members ed25519Spki and mlDsa87Spki.
func VerifyHybridReceiptJSON(evidence any, pairs any) HybridResult {
	if pairs == nil {
		return fail("hybrid-pin-invalid", "pair-missing")
	}
	list, ok := pairs.([]any)
	if !ok {
		return fail("hybrid-pin-invalid", "pin-count")
	}
	typed := make([]HybridPair, 0, len(list))
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok || len(m) != 2 {
			return fail("hybrid-pin-invalid", "pin-shape")
		}
		ed, ok1 := m["ed25519Spki"].(string)
		pq, ok2 := m["mlDsa87Spki"].(string)
		if !ok1 || !ok2 {
			return fail("hybrid-pin-invalid", "pin-shape")
		}
		typed = append(typed, HybridPair{Ed25519Spki: ed, MLDSA87Spki: pq})
	}
	return VerifyHybridReceipt(evidence, typed)
}

func fail(code, detail string) HybridResult { return HybridResult{Code: code, Detail: detail} }

// headerTypesOK reports whether alg is an integer, the content type text, kid a byte string, and crit valid.
func headerTypesOK(h Map) bool {
	alg, _ := h.Get(int64(1))
	cty, _ := h.Get(int64(3))
	kid, _ := h.Get(int64(4))
	_, isInt := alg.(int64)
	_, isText := cty.(string)
	_, isBytes := kid.([]byte)
	return isInt && isText && isBytes && critOK(h)
}

// labelsWithin reports whether every protected label is one of allowed. A label
// that is neither an integer nor text is not a profile label; it is checked by
// type first, because a byte string, array or map cannot index a Go map.
func labelsWithin(h Map, allowed map[any]bool) bool {
	for _, p := range h {
		switch p.Key.(type) {
		case int64, string:
			if !allowed[p.Key] {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// VerifyHybridReceipt verifies hybrid receipt evidence (a JSON object) against the configured receipt pairs.
func VerifyHybridReceipt(evidence any, pairs []HybridPair) HybridResult {
	pins, bad := checkPins(pairs)
	if bad != nil {
		return *bad
	}
	ev, ok := evidence.(map[string]any)
	if !ok {
		return fail("pq-suite-mismatch", "wrapper-members")
	}
	// 1. Wrapper shape.
	version, has := ev["hybrid"]
	if !has {
		for _, k := range []string{"claims", "coseHex", "encoding", "signature", "publicKeyPem"} {
			if _, present := ev[k]; present {
				return fail("pq-signature-missing", "legacy-object")
			}
		}
		return fail("pq-suite-mismatch", "wrapper-members")
	}
	if n, ok := version.(json.Number); !ok || !sameNumber(n, 1) {
		return fail("pq-suite-mismatch", "wrapper-version")
	}
	_, hasRole := ev["receipt"]
	if _, other := ev["checkpoint"]; !hasRole && other {
		return fail("pq-suite-mismatch", "wrapper-role")
	}
	for k := range ev {
		if k != "hybrid" && k != "receipt" && k != "pqCoseHex" {
			return fail("pq-suite-mismatch", "wrapper-members")
		}
	}
	inner, ok := ev["receipt"].(map[string]any)
	if !ok {
		return fail("pq-suite-mismatch", "wrapper-members")
	}
	pqRaw, hasPQ := ev["pqCoseHex"]
	if !hasPQ || pqRaw == "" {
		return fail("pq-signature-missing", "pq-absent")
	}
	pqHex, ok := pqRaw.(string)
	if !ok {
		return fail("pq-signature-bad", "pq-hex-type")
	}
	// 2. PQ hex length.
	if len(pqHex) > hexMax {
		return fail("pq-signature-bad", "pq-hex-too-long")
	}
	// 3. Classic hex and decode.
	classicHex, ok := inner["coseHex"].(string)
	if !ok || classicHex == "" {
		return fail("pq-suite-mismatch", "classic-hex-absent")
	}
	if len(classicHex) > hexMax {
		return fail("pq-suite-mismatch", "classic-hex-too-long")
	}
	classicBytes, err := HexBytes(classicHex)
	if err != nil {
		return fail("pq-suite-mismatch", reason(err))
	}
	c, err := ParseSign1(classicBytes)
	if err != nil {
		return fail("pq-suite-mismatch", reason(err))
	}
	// Header field types and crit are checked in the decode (pq-hybrid-01, Evidence checks 3 and 4).
	if !headerTypesOK(c.Header) {
		return fail("pq-suite-mismatch", "cose-protected-header")
	}
	// 4. PQ hex and decode.
	pqBytes, err := HexBytes(pqHex)
	if err != nil {
		return fail("pq-signature-bad", reason(err))
	}
	q, err := ParseSign1(pqBytes)
	if err != nil {
		return fail("pq-signature-bad", reason(err))
	}
	if !headerTypesOK(q.Header) {
		return fail("pq-signature-bad", "cose-protected-header")
	}
	// 5. Profile.
	classicAllowed := map[any]bool{int64(1): true, int64(2): true, int64(3): true, int64(4): true}
	pqAllowed := map[any]bool{int64(1): true, int64(2): true, int64(3): true, int64(4): true, pairLabel: true}
	if !labelsWithin(c.Header, classicAllowed) || !labelsWithin(q.Header, pqAllowed) {
		return fail("pq-suite-mismatch", "labels")
	}
	if a, _ := c.Header.Get(int64(1)); a != int64(-19) {
		return fail("pq-suite-mismatch", "alg")
	}
	if a, _ := q.Header.Get(int64(1)); a == int64(-48) || a == int64(-49) {
		return fail("pq-suite-mismatch", "pq-alg")
	}
	if a, _ := q.Header.Get(int64(1)); a != int64(-50) {
		return fail("pq-suite-mismatch", "alg")
	}
	cc, _ := c.Header.Get(int64(3))
	qc, _ := q.Header.Get(int64(3))
	if cc != ctyReceipt || qc != ctyReceipt {
		return fail("pq-suite-mismatch", "content-type")
	}
	ck, ok1 := func() ([]byte, bool) { v, _ := c.Header.Get(int64(4)); b, ok := v.([]byte); return b, ok }()
	qk, ok2 := func() ([]byte, bool) { v, _ := q.Header.Get(int64(4)); b, ok := v.([]byte); return b, ok }()
	if !ok1 || !ok2 {
		return fail("pq-suite-mismatch", "kid")
	}
	if string(c.Payload) != string(q.Payload) {
		return fail("pq-suite-mismatch", "payload")
	}
	digest := sha512.Sum384(classicBytes)
	want := Encode([]any{int64(1), []any{int64(-19), int64(-50)}, digest[:]})
	pair, present := q.Header.Get(pairLabel)
	if !present {
		return fail("pq-suite-mismatch", "pair")
	}
	if got, ok := encodeDecoded(pair); !ok || string(got) != string(want) {
		return fail("pq-suite-mismatch", "pair")
	}
	// 6. Presented claims.
	if inner["encoding"] != "cose" {
		return fail("pq-suite-mismatch", "encoding")
	}
	if _, ok := inner["claims"].(map[string]any); !ok {
		return fail("pq-suite-mismatch", "claims")
	}
	claims, err := DecodeReceiptClaims(c.Payload)
	if err != nil {
		return fail("pq-suite-mismatch", "claims")
	}
	if !hashRE.MatchString(claims["policyHash"].(string)) {
		return fail("pq-suite-mismatch", "claims")
	}
	for _, n := range []string{"manifestHash", "prevReceiptHash"} {
		if s, ok := claims[n].(string); ok && !hashRE.MatchString(s) {
			return fail("pq-suite-mismatch", "claims")
		}
	}
	if !SameJSON(inner["claims"], claims) {
		return fail("pq-suite-mismatch", "claims")
	}
	// 7. A configured pair holding both kids.
	var chosen *pin
	for i := range pins {
		if string(kidOf(pins[i].ed)) == string(ck) && string(kidOf(pins[i].pq)) == string(qk) {
			chosen = &pins[i]
			break
		}
	}
	if chosen == nil {
		return fail("issuer-key-mismatch", "kid")
	}
	// 8. Lengths, PQ first.
	if len(q.Signature) != mldsa.MLDSA87SignatureSize {
		return fail("pq-signature-bad", "pq-signature-length")
	}
	if len(c.Signature) != ed25519.SignatureSize {
		return fail("classic-signature-bad", "classic-signature-length")
	}
	// 9. Ed25519, then ML-DSA-87 with an empty context.
	// A key the platform cannot import or use is a failed verification of that half. The canonical
	// envelopes put the key after a fixed 12-octet (Ed25519) or 22-octet (ML-DSA-87) prefix.
	if !ed25519.Verify(ed25519.PublicKey(chosen.ed[12:]), sigStructure(c.Protected, c.Payload), c.Signature) {
		return fail("classic-signature-bad", "classic-verify")
	}
	pqPub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), chosen.pq[22:])
	if err != nil {
		return fail("pq-signature-bad", "pq-verify")
	}
	if err := mldsa.Verify(pqPub, sigStructure(q.Protected, q.Payload), q.Signature, nil); err != nil {
		return fail("pq-signature-bad", "pq-verify")
	}
	return HybridResult{OK: true}
}

// encodeDecoded re-encodes a decoded value of the pair label's shape (ints, byte strings, arrays).
func encodeDecoded(v any) ([]byte, bool) {
	switch x := v.(type) {
	case int64, []byte, string, bool, nil:
		return Encode(x), true
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			b, ok := encodeDecoded(e)
			if !ok {
				return nil, false
			}
			out = append(out, b...)
		}
		return out, true
	}
	return nil, false
}
