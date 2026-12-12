package cedulon

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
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
)

var oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

func mldsaKey(text string) (*mldsa.PublicKey, []byte, error) {
	der, err := publicValueDER(text)
	if err != nil {
		return nil, nil, err
	}
	if !canonicalSPKI(der, true) {
		return nil, nil, errors.New("SPKI is not the canonical envelope")
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil || len(rest) != 0 || !spki.Algorithm.Algorithm.Equal(oidMLDSA87) || len(spki.Algorithm.Parameters.FullBytes) != 0 {
		return nil, nil, errors.New("not ML-DSA-87")
	}
	if again, err := asn1.Marshal(spki); err != nil || string(again) != string(der) {
		return nil, nil, errors.New("SPKI is not canonical")
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), spki.PublicKey.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return pub, der, nil
}

func fail(code, detail string) HybridResult { return HybridResult{Code: code, Detail: detail} }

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
	// 4. PQ hex and decode.
	pqBytes, err := HexBytes(pqHex)
	if err != nil {
		return fail("pq-signature-bad", reason(err))
	}
	q, err := ParseSign1(pqBytes)
	if err != nil {
		return fail("pq-signature-bad", reason(err))
	}
	// 5. Profile.
	classicAllowed := map[any]bool{int64(1): true, int64(2): true, int64(3): true, int64(4): true}
	pqAllowed := map[any]bool{int64(1): true, int64(2): true, int64(3): true, int64(4): true, pairLabel: true}
	if !labelsWithin(c.Header, classicAllowed) || !labelsWithin(q.Header, pqAllowed) {
		return fail("pq-suite-mismatch", "labels")
	}
	if !critOK(c.Header) || !critOK(q.Header) {
		return fail("pq-suite-mismatch", "crit")
	}
	if a, _ := c.Header.Get(int64(1)); a != int64(-19) {
		return fail("pq-suite-mismatch", "alg")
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
	var edPub ed25519.PublicKey
	var pqPub *mldsa.PublicKey
	for _, p := range pairs {
		e, eDer, err1 := ed25519Key(p.Ed25519Spki)
		m, mDer, err2 := mldsaKey(p.MLDSA87Spki)
		if err1 != nil || err2 != nil {
			continue
		}
		if string(kidOf(eDer)) == string(ck) && string(kidOf(mDer)) == string(qk) {
			edPub, pqPub = e, m
			break
		}
	}
	if pqPub == nil {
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
	if !ed25519.Verify(edPub, sigStructure(c.Protected, c.Payload), c.Signature) {
		return fail("classic-signature-bad", "classic-verify")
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
