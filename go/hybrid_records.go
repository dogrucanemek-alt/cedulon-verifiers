package cedulon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"sort"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// Hybrid records from the published 0.24.0: dispute openings, recipient
// retention, rail and effect extracts, manifests, decision records, inclusion
// envelopes, countersignatures, blinded holder presentations, and dispute
// reports. Trust is the caller's pins. A refusal keeps the reference code and
// detail, including an empty detail.

const (
	ctyBlinded       = "application/cedulon-receipt+sd-cwt"
	ctyKBT           = "application/kb+cwt"
	ctyManifestCbor  = "application/cedulon-manifest+cbor"
	ctyInclusionCbor = "application/cedulon-inclusion+cbor"
	ctyDecisionRec   = "application/cedulon-decision-record+cbor"
	ctyCounter       = "application/cedulon-countersign+cbor"
	ctyRailExtract   = "application/cedulon-rail-extract+json"
	ctyEffectExtract = "application/cedulon-effect-extract+json"
	sdCwtTyp         = int64(293)
	kbtTyp           = int64(294)
	sdAlgSHA256      = int64(-16)
	hdrTyp           = int64(16)
	hdrKcwt          = int64(13)
	hdrSDAlg         = int64(170)
	hdrSDClaims      = int64(17)
	rfc9162Alg       = "rfc9162-sha256"
)

// HybridRecordOutcome is one case. A dispute chain sets HasReport and leaves
// Result unused. Every other kind sets Result.
type HybridRecordOutcome struct {
	Result    HybridResult
	Report    DisputeReport
	HasReport bool
}

type fullPin struct {
	ed, pq []byte
	edPEM  string
}

type cborSimple int

// VerifyHybridRecord checks one hybrid-records case. kind is the directory
// name. evidence and caller are the case objects. pins maps a pin name to its
// pair. Decode the JSON with DecodeOrdered: numbers stay json.Number, and
// object member order is kept. A plain map has no order, and the first unknown
// member of an effect extract depends on it.
func VerifyHybridRecord(kind string, evidence, caller map[string]any, pins map[string]HybridPair) HybridRecordOutcome {
	switch kind {
	case "dispute-opening":
		groups, _, res := resolveRoots(caller["roots"], pins)
		if !res.OK {
			return single(res)
		}
		held, ok := stringSlice(caller["heldReceiptHashes"])
		if !ok {
			return single(blank("dispute-shape"))
		}
		opening, ok := asMap(evidence["opening"])
		if !ok {
			return single(fail("pq-suite-mismatch", "wrapper-type"))
		}
		return single(verifyRecordOpening(opening, groups, held))
	case "recipient-retention":
		pol, res := resolveFull(caller["recipientPolicy"], pins)
		if !res.OK {
			return single(res)
		}
		statement, ok1 := asMap(evidence["statement"])
		disclosure, ok2 := asMap(evidence["disclosure"])
		if !ok1 || !ok2 {
			return single(blank("dispute-shape"))
		}
		return single(verifyRecordRetention(statement, disclosure, pol))
	case "rail-extract":
		return single(verifyExtractKind(evidence["extract"], caller["policy"], pins, ctyRailExtract, true))
	case "effect-extract":
		return single(verifyExtractKind(evidence["extract"], caller["policy"], pins, ctyEffectExtract, false))
	case "manifest":
		return single(verifyWrappedRecord(evidence["manifest"], caller["policy"], pins, ctyManifestCbor, manifestMembers, manifestClaims))
	case "decision-record":
		return single(verifyWrappedRecord(evidence["record"], caller["policy"], pins, ctyDecisionRec, decisionMembers, decisionClaims))
	case "inclusion":
		return single(verifySibling(evidence["receipt"], caller["policy"], pins, inclusionForm, ctyInclusionCbor, verifyInclusionClassic))
	case "countersign":
		return single(verifySibling(evidence["receipt"], caller["policy"], pins, counterForm, ctyCounter, verifyCounterClassic))
	case "blinded-holder":
		pol, res := resolveFull(caller["policy"], pins)
		if !res.OK {
			return single(res)
		}
		presentation, ok := asMap(evidence["presentation"])
		if !ok {
			return single(fail("pq-suite-mismatch", "presented-object"))
		}
		aud, _ := caller["aud"].(string)
		return single(verifyHybridHolder(presentation, pol, aud))
	case "dispute":
		return HybridRecordOutcome{Report: verifyRecordDispute(evidence, caller, pins), HasReport: true}
	default:
		return single(blank("dispute-shape"))
	}
}

func single(r HybridResult) HybridRecordOutcome { return HybridRecordOutcome{Result: r} }

func blank(code string) HybridResult { return fail(code, "") }

func resolveFull(spec any, named map[string]HybridPair) ([]fullPin, HybridResult) {
	obj, ok := asMap(spec)
	if !ok {
		return nil, fail("hybrid-policy-invalid", "policy")
	}
	raw, ok := obj["pins"].([]any)
	if !ok || len(raw) < 1 {
		return nil, fail("hybrid-policy-invalid", "policy")
	}
	pairs := make([]HybridPair, 0, len(raw))
	for _, item := range raw {
		name, ok := item.(string)
		if !ok {
			return nil, fail("hybrid-policy-invalid", "policy")
		}
		pair, ok := named[name]
		if !ok {
			return nil, fail("hybrid-policy-invalid", "policy")
		}
		pairs = append(pairs, pair)
	}
	checked, bad := checkPins(pairs)
	if bad != nil {
		return nil, fail("hybrid-policy-invalid", "policy")
	}
	out := make([]fullPin, len(checked))
	for i := range checked {
		out[i] = fullPin{ed: checked[i].ed, pq: checked[i].pq, edPEM: pairs[i].Ed25519Spki}
	}
	return out, HybridResult{OK: true}
}

func resolveRoots(spec any, named map[string]HybridPair) ([][]fullPin, []string, HybridResult) {
	obj, ok := asMap(spec)
	if !ok {
		return nil, nil, fail("hybrid-policy-invalid", "roots")
	}
	for key := range obj {
		if key != "issuer" && key != "payee" && key != "arbiter" {
			return nil, nil, fail("hybrid-policy-invalid", "roots")
		}
	}
	if _, ok := obj["issuer"]; !ok {
		return nil, nil, fail("hybrid-policy-invalid", "roots.issuer")
	}
	var groups [][]fullPin
	var arbiter []string
	for _, name := range []string{"issuer", "payee", "arbiter"} {
		item, present := obj[name]
		if !present || item == nil {
			continue
		}
		pins, res := resolveFull(item, named)
		if !res.OK {
			return nil, nil, fail("hybrid-policy-invalid", "roots."+name)
		}
		groups = append(groups, pins)
		if name == "arbiter" {
			for _, p := range pins {
				arbiter = append(arbiter, p.edPEM)
			}
		}
	}
	return groups, arbiter, HybridResult{OK: true}
}

func recordHybridOne(v any) bool {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return err == nil && f == 1
	case int64:
		return n == 1
	case int:
		return n == 1
	case float64:
		return n == 1
	default:
		return false
	}
}

func looksClassic(m map[string]any) bool {
	for _, key := range []string{"claims", "coseHex", "encoding", "signature", "publicKeyPem"} {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

func takeHex(s, tooLong string) ([]byte, string) {
	n := utf16Units(s)
	if n > hexMax {
		return nil, tooLong
	}
	if n%2 != 0 {
		return nil, "hex-odd"
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
			return nil, "hex-not-lowercase"
		default:
			return nil, "hex-not-hex"
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, "hex-not-hex"
	}
	return b, ""
}

func coseDetail(err error) string {
	if err == nil {
		return ""
	}
	if r, ok := err.(Refusal); ok {
		return string(r)
	}
	return "cose-protected-header"
}

type openedHalf struct {
	nested       map[string]any
	classic, pq  *Sign1
	classicBytes []byte
}

func verifyEnvelope(evidence map[string]any, pins []fullPin, contentType string, claims func([]byte, map[string]any) *HybridResult) (HybridResult, *fullPin) {
	nested, pqHex, res := openWrapper(evidence)
	if res != nil {
		return *res, nil
	}
	opened, res := openHalves(nested, pqHex, contentType)
	if res != nil {
		return *res, nil
	}
	if claims != nil {
		if rejected := claims(opened.classic.Payload, opened.nested); rejected != nil {
			return *rejected, nil
		}
	}
	chosen, res2 := findFull(opened.classic.Header, opened.pq.Header, pins)
	if !res2.OK {
		return res2, nil
	}
	if verdict := verifyHalves(opened.classic, opened.pq, *chosen); !verdict.OK {
		return verdict, nil
	}
	return HybridResult{OK: true}, chosen
}

func openWrapper(evidence map[string]any) (map[string]any, string, *HybridResult) {
	if evidence == nil {
		r := fail("pq-suite-mismatch", "wrapper-type")
		return nil, "", &r
	}
	hybrid, hasHybrid := evidence["hybrid"]
	if !hasHybrid {
		r := fail("pq-signature-missing", "legacy-object")
		if !looksClassic(evidence) {
			r = fail("pq-suite-mismatch", "wrapper-members")
		}
		return nil, "", &r
	}
	if !recordHybridOne(hybrid) {
		r := fail("pq-suite-mismatch", "wrapper-version")
		return nil, "", &r
	}
	_, hasReceipt := evidence["receipt"]
	_, hasCheckpoint := evidence["checkpoint"]
	if hasCheckpoint && !hasReceipt {
		r := fail("pq-suite-mismatch", "wrapper-role")
		return nil, "", &r
	}
	for key := range evidence {
		if key != "hybrid" && key != "receipt" && key != "pqCoseHex" {
			r := fail("pq-suite-mismatch", "wrapper-members")
			return nil, "", &r
		}
	}
	nested, ok := asMap(evidence["receipt"])
	if !ok {
		r := fail("pq-suite-mismatch", "wrapper-role")
		return nil, "", &r
	}
	pq, hasPQ := evidence["pqCoseHex"]
	if !hasPQ || pq == "" {
		r := fail("pq-signature-missing", "pq-absent")
		return nil, "", &r
	}
	pqHex, ok := pq.(string)
	if !ok {
		r := fail("pq-signature-bad", "pq-hex-type")
		return nil, "", &r
	}
	return nested, pqHex, nil
}

func openHalves(nested map[string]any, pqHex, contentType string) (openedHalf, *HybridResult) {
	if utf16Units(pqHex) > hexMax {
		r := fail("pq-signature-bad", "pq-hex-too-long")
		return openedHalf{}, &r
	}
	classicValue, hasClassic := nested["coseHex"]
	classicHex, ok := classicValue.(string)
	if !hasClassic || !ok || classicHex == "" {
		r := fail("pq-suite-mismatch", "classic-hex-absent")
		return openedHalf{}, &r
	}
	if utf16Units(classicHex) > hexMax {
		r := fail("pq-suite-mismatch", "classic-hex-too-long")
		return openedHalf{}, &r
	}
	classicRaw, detail := takeHex(classicHex, "classic-hex-too-long")
	if detail != "" {
		r := fail("pq-suite-mismatch", detail)
		return openedHalf{}, &r
	}
	classicBytes := classicRaw
	if contentType == ctyBlinded {
		kind, issued := classifyBlinded(classicRaw)
		if kind != "other" {
			classicBytes = issued
		}
	}
	classic, err := ParseSign1(classicBytes)
	if err != nil {
		r := fail("pq-suite-mismatch", coseDetail(err))
		return openedHalf{}, &r
	}
	pqRaw, detail := takeHex(pqHex, "pq-hex-too-long")
	if detail != "" {
		r := fail("pq-signature-bad", detail)
		return openedHalf{}, &r
	}
	pq, err := ParseSign1(pqRaw)
	if err != nil {
		r := fail("pq-signature-bad", coseDetail(err))
		return openedHalf{}, &r
	}
	if problem := profileProblem(classic.Header, pq.Header, classic.Payload, pq.Payload, classicBytes, contentType, false); problem != "" {
		r := fail("pq-suite-mismatch", problem)
		return openedHalf{}, &r
	}
	return openedHalf{nested, classic, pq, classicBytes}, nil
}

func findFull(classic, pq Map, pins []fullPin) (*fullPin, HybridResult) {
	ck, ok1 := classic.Get(int64(4))
	qk, ok2 := pq.Get(int64(4))
	ckb, ok3 := ck.([]byte)
	qkb, ok4 := qk.([]byte)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, fail("pq-suite-mismatch", "cose-protected-header")
	}
	for i := range pins {
		if bytes.Equal(kidOf(pins[i].ed), ckb) && bytes.Equal(kidOf(pins[i].pq), qkb) {
			chosen := pins[i]
			return &chosen, HybridResult{OK: true}
		}
	}
	return nil, fail("issuer-key-mismatch", "kid")
}

// verifyClassicHalf is the Ed25519 half of verifyHalves. A signature of the
// wrong length, or one that does not verify under ed, is classic-signature-bad.
func verifyClassicHalf(classic *Sign1, ed []byte) HybridResult {
	if len(classic.Signature) != ed25519.SignatureSize {
		return fail("classic-signature-bad", "classic-signature-length")
	}
	if !edVerify(ed, sigStructure(classic.Protected, classic.Payload), classic.Signature) {
		return fail("classic-signature-bad", "classic-verify")
	}
	return HybridResult{OK: true}
}

func verifyHalves(classic, pq *Sign1, chosen fullPin) HybridResult {
	if len(pq.Signature) != mldsa.MLDSA87SignatureSize {
		return fail("pq-signature-bad", "pq-signature-length")
	}
	if verdict := verifyClassicHalf(classic, chosen.ed); !verdict.OK {
		return verdict
	}
	if !pqVerify(chosen.pq, sigStructure(pq.Protected, pq.Payload), pq.Signature) {
		return fail("pq-signature-bad", "pq-verify")
	}
	return HybridResult{OK: true}
}

func edVerify(der, tbs, sig []byte) bool {
	if len(der) != len(ed25519Prefix)+ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(der[len(ed25519Prefix):]), tbs, sig)
}

func pqVerify(der, tbs, sig []byte) bool {
	if len(der) != len(mldsa87Prefix)+2592 {
		return false
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), der[len(mldsa87Prefix):])
	if err != nil {
		return false
	}
	return mldsa.Verify(pub, tbs, sig, nil) == nil
}

func profileProblem(classic, pq Map, classicPayload, pqPayload, classicBytes []byte, contentType string, kbt bool) string {
	var classicProblem string
	if kbt {
		classicProblem = kbtLabelProblem(classic)
	} else {
		classicProblem = labelProblem(classic, false)
	}
	if classicProblem == "" {
		classicProblem = labelProblem(pq, true)
	}
	if classicProblem != "" {
		return classicProblem
	}
	if alg, _ := classic.Get(int64(1)); alg != int64(-19) {
		return "classic-alg"
	}
	if alg, _ := pq.Get(int64(1)); alg != int64(-50) {
		return "pq-alg"
	}
	ccty, _ := classic.Get(int64(3))
	pcty, _ := pq.Get(int64(3))
	if ccty != contentType || pcty != contentType {
		return "content-type"
	}
	if contentType == ctyBlinded {
		typ, _ := classic.Get(hdrTyp)
		sd, _ := classic.Get(hdrSDAlg)
		if typ != sdCwtTyp || sd != sdAlgSHA256 {
			return "protected-label"
		}
	}
	if !bytes.Equal(classicPayload, pqPayload) {
		return "payload"
	}
	sum := sha512.Sum384(classicBytes)
	return pairProblem(pq, sum[:])
}

func labelProblem(header Map, pq bool) string {
	cty, _ := header.Get(int64(3))
	if !pq && cty == "application/cedulon-receipt+cbor" {
		if _, ok := header.Get(hdrTyp); ok {
			return "protected-label"
		}
		if _, ok := header.Get(hdrKcwt); ok {
			return "protected-label"
		}
	}
	blinded := cty == ctyBlinded
	sawPair := false
	for _, p := range header {
		switch key := p.Key.(type) {
		case int64:
			if key == 1 || key == 2 || key == 3 || key == 4 {
				continue
			}
			if blinded && (key == hdrTyp || key == hdrSDAlg) {
				continue
			}
			return "protected-label"
		case string:
			if key == pairLabel {
				sawPair = true
				if !pq {
					return "classic-pair-label"
				}
				continue
			}
			return "protected-label"
		default:
			return "protected-label"
		}
	}
	if pq && !sawPair {
		return "pair-missing"
	}
	return ""
}

func kbtLabelProblem(header Map) string {
	for _, p := range header {
		switch key := p.Key.(type) {
		case int64:
			if key == 1 || key == 2 || key == 3 || key == 4 || key == hdrKcwt {
				continue
			}
			if key == hdrTyp && p.Value == kbtTyp {
				continue
			}
			return "protected-label"
		case string:
			if key == pairLabel {
				return "classic-pair-label"
			}
			return "protected-label"
		default:
			return "protected-label"
		}
	}
	return ""
}

func pairProblem(header Map, digest []byte) string {
	value, ok := header.Get(pairLabel)
	if !ok {
		return "pair-missing"
	}
	arr, ok := value.([]any)
	if !ok || len(arr) != 3 || arr[0] != int64(1) {
		return "pair-value"
	}
	algs, ok := arr[1].([]any)
	if !ok || len(algs) != 2 || algs[0] != int64(-19) || algs[1] != int64(-50) {
		return "pair-value"
	}
	got, ok := arr[2].([]byte)
	if !ok || len(got) != len(digest) {
		return "pair-value"
	}
	if !bytes.Equal(got, digest) {
		return "pair-digest"
	}
	return ""
}

func verifyExtractKind(evidence, policy any, named map[string]HybridPair, contentType string, rail bool) HybridResult {
	pins, res := resolveFull(policy, named)
	if !res.OK {
		return res
	}
	obj, ok := asMap(evidence)
	if !ok {
		return fail("pq-suite-mismatch", "wrapper-type")
	}
	for key := range obj {
		if key != "body" && key != "signature" && key != "publicKeyPem" && key != "pqCoseHex" {
			return fail("pq-suite-mismatch", "wrapper-members")
		}
	}
	_, hasPQ := obj["pqCoseHex"]
	_, hasSig := obj["signature"]
	if !hasPQ || !hasSig {
		return fail("pq-signature-missing", "legacy-object")
	}
	pqHex, ok := obj["pqCoseHex"].(string)
	if !ok {
		if obj["pqCoseHex"] == "" {
			return fail("pq-signature-missing", "pq-absent")
		}
		return fail("pq-signature-bad", "pq-hex-type")
	}
	if pqHex == "" {
		return fail("pq-signature-missing", "pq-absent")
	}
	if utf16Units(pqHex) > hexMax {
		return fail("pq-signature-bad", "pq-hex-too-long")
	}
	signature, ok := obj["signature"].(string)
	if !ok {
		return fail("classic-signature-bad", "classic-signature-type")
	}
	carriedPEM, ok := obj["publicKeyPem"].(string)
	if !ok {
		return fail("issuer-key-mismatch", "carried-key")
	}
	_, carriedDER, err := ed25519Key(carriedPEM)
	if err != nil {
		return fail("issuer-key-mismatch", "carried-key")
	}
	body, hasBody := obj["body"]
	if !hasBody {
		body = nil
	}
	var shape string
	if rail {
		shape = railShape(body)
	} else {
		shape = effectShape(body)
	}
	if shape != "" {
		return fail("pq-suite-mismatch", shape)
	}
	if _, err := jcs(body); err != nil {
		return fail("pq-suite-mismatch", err.Error())
	}
	payloadText, err := jcs(body)
	if err != nil {
		return fail("pq-suite-mismatch", err.Error())
	}
	anchored, ok := anchoredOctets(body, signature, carriedDER)
	if !ok {
		return fail("pq-suite-mismatch", "anchored-octets")
	}
	payload := []byte(payloadText)
	classicSig, ok := decodeB64(signature)
	if !ok {
		return fail("classic-signature-bad", "classic-signature-length")
	}
	pqRaw, detail := takeHex(pqHex, "pq-hex-too-long")
	if detail != "" {
		return fail("pq-signature-bad", detail)
	}
	pq, err := ParseSign1(pqRaw)
	if err != nil {
		return fail("pq-signature-bad", coseDetail(err))
	}
	if problem := extractProfile(pq.Header, pq.Payload, payload, anchored, contentType); problem != "" {
		return fail("pq-suite-mismatch", problem)
	}
	pqKid, ok := pq.Header.Get(int64(4))
	pqKidB, ok2 := pqKid.([]byte)
	if !ok || !ok2 {
		return fail("pq-suite-mismatch", "cose-protected-header")
	}
	var chosen *fullPin
	for i := range pins {
		if bytes.Equal(kidOf(pins[i].ed), kidOf(carriedDER)) && bytes.Equal(kidOf(pins[i].pq), pqKidB) {
			c := pins[i]
			chosen = &c
			break
		}
	}
	if chosen == nil || !bytes.Equal(chosen.ed, carriedDER) {
		return fail("issuer-key-mismatch", "kid")
	}
	if len(pq.Signature) != mldsa.MLDSA87SignatureSize {
		return fail("pq-signature-bad", "pq-signature-length")
	}
	if len(classicSig) != ed25519.SignatureSize {
		return fail("classic-signature-bad", "classic-signature-length")
	}
	if !edVerify(chosen.ed, payload, classicSig) {
		return fail("classic-signature-bad", "classic-verify")
	}
	if !pqVerify(chosen.pq, sigStructure(pq.Protected, pq.Payload), pq.Signature) {
		return fail("pq-signature-bad", "pq-verify")
	}
	return HybridResult{OK: true}
}

func extractProfile(header Map, pqPayload, payload, anchored []byte, contentType string) string {
	saw := false
	for _, p := range header {
		switch key := p.Key.(type) {
		case int64:
			if key == 1 || key == 3 || key == 4 {
				continue
			}
			return "protected-label"
		case string:
			if key == pairLabel {
				saw = true
				continue
			}
			return "protected-label"
		default:
			return "protected-label"
		}
	}
	if !saw {
		return "pair-missing"
	}
	if alg, _ := header.Get(int64(1)); alg != int64(-50) {
		return "pq-alg"
	}
	if cty, _ := header.Get(int64(3)); cty != contentType {
		return "content-type"
	}
	if !bytes.Equal(pqPayload, payload) {
		return "payload"
	}
	sum := sha512.Sum384(anchored)
	return pairProblem(header, sum[:])
}

func railShape(body any) string {
	rec, ok := asMap(body)
	if !ok {
		return "missing-extract-body"
	}
	for _, field := range []string{"accountId", "railId", "windowStartMs", "windowEndMs", "settlements"} {
		if _, present := rec[field]; !present {
			return "missing-extract-" + field
		}
	}
	if _, ok := rec["accountId"].(string); !ok {
		return "missing-extract-accountId"
	}
	if _, ok := rec["railId"].(string); !ok {
		return "missing-extract-railId"
	}
	start, ok := safeInt(rec["windowStartMs"])
	if !isNumber(rec["windowStartMs"]) {
		return "missing-extract-windowStartMs"
	}
	if !ok {
		return "malformed-extract-windowStartMs"
	}
	end, ok := safeInt(rec["windowEndMs"])
	if !isNumber(rec["windowEndMs"]) {
		return "missing-extract-windowEndMs"
	}
	if !ok {
		return "malformed-extract-windowEndMs"
	}
	if end <= start {
		return "malformed-extract-window"
	}
	rows, ok := rec["settlements"].([]any)
	if !ok {
		return "missing-extract-settlements"
	}
	for _, row := range rows {
		s, ok := asMap(row)
		if !ok {
			return "renamed-settlement-ref"
		}
		for _, field := range []string{"ref", "amount", "currency", "timestampMs"} {
			if _, present := s[field]; !present {
				return "renamed-settlement-" + field
			}
		}
		if _, ok := s["ref"].(string); !ok {
			return "renamed-settlement-ref"
		}
		amount, ok := s["amount"].(string)
		if !ok || !amountRE.MatchString(amount) {
			return "renamed-settlement-amount"
		}
		if _, ok := s["currency"].(string); !ok {
			return "renamed-settlement-currency"
		}
		if !isNumber(s["timestampMs"]) {
			return "renamed-settlement-timestampMs"
		}
		if _, ok := safeInt(s["timestampMs"]); !ok {
			return "malformed-settlement-timestampMs"
		}
		if _, present := s["beneficiary"]; present {
			if _, ok := s["beneficiary"].(string); !ok {
				return "malformed-settlement-beneficiary"
			}
		}
	}
	if skew, present := rec["clockSkewMs"]; present {
		n, ok := safeInt(skew)
		if !ok || n < 0 {
			return "malformed-extract-clockSkewMs"
		}
	}
	return ""
}

func effectShape(body any) string {
	rec, ok := asMap(body)
	if !ok {
		return "missing-extract-body"
	}
	if extra := unknownEffect(rec, objectKeys(body), []string{"deciderId", "channelId", "windowStartMs", "windowEndMs", "effects"}); extra != "" {
		return extra
	}
	for _, field := range []string{"deciderId", "channelId", "windowStartMs", "windowEndMs", "effects"} {
		if _, present := rec[field]; !present {
			return "missing-extract-" + field
		}
	}
	if s, ok := rec["deciderId"].(string); !ok || s == "" {
		return "missing-extract-deciderId"
	}
	if s, ok := rec["channelId"].(string); !ok || s == "" {
		return "missing-extract-channelId"
	}
	start, ok1 := safeInt(rec["windowStartMs"])
	end, ok2 := safeInt(rec["windowEndMs"])
	if !ok1 {
		return "malformed-extract-windowStartMs"
	}
	if !ok2 {
		return "malformed-extract-windowEndMs"
	}
	if end <= start {
		return "malformed-extract-window"
	}
	rows, ok := rec["effects"].([]any)
	if !ok {
		return "missing-extract-effects"
	}
	for _, row := range rows {
		s, ok := asMap(row)
		if !ok {
			return "renamed-effect-ref"
		}
		if extra := unknownEffect(s, objectKeys(row), []string{"ref", "effectHash", "effectClass", "timestampMs", "actor"}); extra != "" {
			return extra
		}
		for _, field := range []string{"ref", "effectHash", "effectClass", "timestampMs"} {
			if _, present := s[field]; !present {
				return "renamed-effect-" + field
			}
		}
		if ref, ok := s["ref"].(string); !ok || ref == "" {
			return "empty-effect-ref"
		}
		if hash, ok := s["effectHash"].(string); !ok || !hashRE.MatchString(hash) {
			return "malformed-effect-hash"
		}
		if class, ok := s["effectClass"].(string); !ok || class == "" {
			return "renamed-effect-effectClass"
		}
		ts, ok := safeInt(s["timestampMs"])
		if !ok {
			return "malformed-effect-timestampMs"
		}
		if _, present := s["actor"]; present {
			if _, ok := s["actor"].(string); !ok {
				return "malformed-effect-actor"
			}
		}
		if ts < start || ts >= end {
			return "effect-outside-window"
		}
	}
	return ""
}

// The first unknown member is the one Object.keys names. An integer index is a
// canonical decimal string whose value is in [0, 2^32-2]. Those keys come
// first, in ascending numeric order. Every other unknown key keeps document
// order. order is nil when the object was not decoded with decodeOrdered.
func unknownEffect(rec map[string]any, order []string, allowed []string) string {
	keys := order
	if keys == nil {
		keys = make([]string, 0, len(rec))
		for key := range rec {
			keys = append(keys, key)
		}
	}
	var indices, rest []string
	for _, key := range keys {
		if containsString(allowed, key) {
			continue
		}
		if _, ok := arrayIndex(key); ok {
			indices = append(indices, key)
		} else {
			rest = append(rest, key)
		}
	}
	if len(indices) > 0 {
		sort.Slice(indices, func(i, j int) bool {
			left, _ := arrayIndex(indices[i])
			right, _ := arrayIndex(indices[j])
			return left < right
		})
		return "unknown-effect-field-" + indices[0]
	}
	if len(rest) > 0 {
		return "unknown-effect-field-" + rest[0]
	}
	return ""
}

func containsString(list []string, key string) bool {
	for _, name := range list {
		if name == key {
			return true
		}
	}
	return false
}

func arrayIndex(key string) (uint64, bool) {
	if key == "" || (len(key) > 1 && key[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(key, 10, 64)
	if err != nil || n >= 4294967295 {
		return 0, false
	}
	return n, true
}

func isNumber(v any) bool {
	switch v.(type) {
	case json.Number, int64, int, float64:
		return true
	default:
		return false
	}
}

func safeInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		if n > maxSafe || n < -maxSafe {
			return 0, false
		}
		return n, true
	case int:
		return safeInt(int64(n))
	case float64:
		if math.IsInf(n, 0) || math.IsNaN(n) || n != math.Trunc(n) || n > float64(maxSafe) || n < -float64(maxSafe) {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		f, err := strconv.ParseFloat(string(n), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f != math.Trunc(f) || f > float64(maxSafe) || f < -float64(maxSafe) {
			return 0, false
		}
		return int64(f), true
	default:
		return 0, false
	}
}

func decodeB64(s string) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err == nil {
		return raw, true
	}
	raw, err = base64.RawStdEncoding.DecodeString(s)
	if err == nil {
		return raw, true
	}
	return nil, false
}

func anchoredOctets(body any, signature string, der []byte) ([]byte, bool) {
	sig, ok := decodeB64(signature)
	if !ok {
		return nil, false
	}
	text, err := jcs(map[string]any{
		"body":      body,
		"signature": base64.StdEncoding.EncodeToString(sig),
		"spki":      base64.StdEncoding.EncodeToString(der),
	})
	if err != nil {
		return nil, false
	}
	return []byte(text), true
}

func utf16Less(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// ord is one JSON object. keys is document order; a repeated key keeps its
// first position and its last value. m holds the values.
type ord struct {
	keys []string
	m    map[string]any
}

func asMap(v any) (map[string]any, bool) {
	switch t := v.(type) {
	case *ord:
		if t == nil {
			return nil, false
		}
		return t.m, true
	case map[string]any:
		return t, true
	default:
		return nil, false
	}
}

func objectKeys(v any) []string {
	t, ok := v.(*ord)
	if !ok || t == nil {
		return nil
	}
	return t.keys
}

// DecodeOrdered decodes one JSON object for VerifyHybridRecord. Numbers stay
// json.Number, and every object nested inside it keeps the member order of the
// text, which JavaScript's Object.keys gives the reference; the returned root
// is a plain map and has no order of its own. Only whitespace may follow the
// object, and values nest at most MaxDecodeDepth levels. It does not bound the
// size of raw: apply the presented-file rules before decoding.
func DecodeOrdered(raw []byte) (map[string]any, error) {
	v, err := decodeOrdered(raw)
	if err != nil {
		return nil, err
	}
	m, ok := asMap(v)
	if !ok {
		return nil, errText("not-object")
	}
	return m, nil
}

func decodeOrdered(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := decodeValue(dec, 1)
	if err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errText("trailing")
		}
		return nil, err
	}
	return v, nil
}

// MaxDecodeDepth is the deepest nesting DecodeOrdered reads, the presented-file
// bound of pq-hybrid-01. A deeper value is refused before it is read, so the
// recursion is bounded.
const MaxDecodeDepth = 64

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if depth > MaxDecodeDepth {
		return nil, errText("depth")
	}
	switch delim {
	case '{':
		o := &ord{m: map[string]any{}}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errText("object-key")
			}
			val, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			if _, seen := o.m[key]; !seen {
				o.keys = append(o.keys, key)
			}
			o.m[key] = val
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim('}') {
			return nil, errText("object-end")
		}
		return o, nil
	case '[':
		arr := []any{}
		for dec.More() {
			val, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim(']') {
			return nil, errText("array-end")
		}
		return arr, nil
	default:
		return nil, errText("delim")
	}
}

func jcs(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "null", nil
	case bool:
		if x {
			return "true", nil
		}
		return "false", nil
	case string:
		return jcsString(x)
	case json.Number:
		n, ok := safeInt(x)
		if !ok {
			return "", errText("non-finite-number")
		}
		return strconv.FormatInt(n, 10), nil
	case int64:
		return strconv.FormatInt(x, 10), nil
	case int:
		return strconv.FormatInt(int64(x), 10), nil
	case float64:
		n, ok := safeInt(x)
		if !ok {
			return "", errText("non-finite-number")
		}
		return strconv.FormatInt(n, 10), nil
	case []any:
		parts := make([]string, len(x))
		for i, item := range x {
			s, err := jcs(item)
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		return "[" + join(parts) + "]", nil
	case *ord:
		if x == nil {
			return "", errText("unencodable")
		}
		return jcs(x.m)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for key := range x {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		parts := make([]string, len(keys))
		for i, key := range keys {
			ks, err := jcsString(key)
			if err != nil {
				return "", err
			}
			vs, err := jcs(x[key])
			if err != nil {
				return "", err
			}
			parts[i] = ks + ":" + vs
		}
		return "{" + join(parts) + "}", nil
	default:
		return "", errText("unencodable")
	}
}

type textErr string

func (e textErr) Error() string { return string(e) }

func errText(s string) error { return textErr(s) }

func join(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ","
		}
		out += p
	}
	return out
}

func jcsString(s string) (string, error) {
	out := make([]byte, 0, len(s)+2)
	out = append(out, '"')
	for _, r := range s {
		if r >= 0xD800 && r <= 0xDFFF {
			return "", errText("lone-surrogate")
		}
		switch r {
		case '"', '\\':
			out = append(out, '\\', byte(r))
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if r < 0x20 {
				out = append(out, '\\', 'u', '0', '0')
				const hexd = "0123456789abcdef"
				out = append(out, hexd[r>>4], hexd[r&0xf])
			} else {
				out = append(out, string(r)...)
			}
		}
	}
	out = append(out, '"')
	return string(out), nil
}

var (
	manifestMembers = map[string]bool{"body": true, "signature": true, "publicKeyPem": true, "encoding": true, "coseHex": true}
	decisionMembers = map[string]bool{"claims": true, "publicKeyPem": true, "encoding": true, "coseHex": true}
	decisionNames   = []string{
		"decider", "subject", "requestHash", "policyHash", "inputsHash", "decision", "reasonCode",
		"ref", "effectHash", "timestampMs", "nonce", "prevRecordHash", "effectClass",
	}
)

func verifyWrappedRecord(evidence, policy any, named map[string]HybridPair, contentType string, allowed map[string]bool, claims func([]byte, map[string]any) *HybridResult) HybridResult {
	pins, res := resolveFull(policy, named)
	if !res.OK {
		return res
	}
	obj, ok := asMap(evidence)
	if !ok {
		return fail("pq-suite-mismatch", "wrapper-type")
	}
	if _, has := obj["hybrid"]; has {
		inner, isObj := asMap(obj["receipt"])
		if isObj {
			for key := range inner {
				if !allowed[key] {
					return fail("pq-suite-mismatch", "wrapper-members")
				}
			}
		}
	}
	got, _ := verifyEnvelope(obj, pins, contentType, claims)
	return got
}

func manifestClaims(payload []byte, _ map[string]any) *HybridResult {
	if !manifestPayload(payload) {
		r := fail("pq-suite-mismatch", "claims")
		return &r
	}
	return nil
}

func manifestPayload(payload []byte) bool {
	decoded, err := Decode(payload)
	m, ok := decoded.(Map)
	if err != nil || !ok {
		return false
	}
	for _, label := range []int64{-70201, -70202, -70203, -70204, -70205} {
		if s, ok := m.Get(label); !ok || !isString(s) {
			return false
		}
	}
	exp, ok := m.Get(int64(-70206))
	if !ok {
		return false
	}
	n, ok := exp.(int64)
	if !ok || n < 0 || n > maxSafe {
		return false
	}
	ap2, ok := m.Get(int64(-70207))
	if !ok || (ap2 != nil && !isString(ap2)) {
		return false
	}
	if payee, present := m.Get(int64(-70208)); present && !isString(payee) {
		return false
	}
	return true
}

func isString(v any) bool {
	_, ok := v.(string)
	return ok
}

func decisionClaims(payload []byte, nested map[string]any) *HybridResult {
	refused := fail("pq-suite-mismatch", "claims")
	signed, ok := decisionFrom(payload)
	if !ok {
		return &refused
	}
	presented, ok := asMap(nested["claims"])
	if !ok || len(presented) != len(decisionNames) {
		return &refused
	}
	for _, name := range decisionNames {
		got, present := presented[name]
		if !present || !sameValue(signed[name], got) {
			return &refused
		}
	}
	return nil
}

func decisionFrom(payload []byte) (map[string]any, bool) {
	decoded, err := Decode(payload)
	m, ok := decoded.(Map)
	if err != nil || !ok {
		return nil, false
	}
	out := map[string]any{}
	text := func(label int64) (string, bool) {
		v, ok := m.Get(label)
		s, is := v.(string)
		return s, ok && is
	}
	textOrNull := func(label int64) (any, bool) {
		v, ok := m.Get(label)
		if !ok {
			return nil, false
		}
		if v == nil {
			return nil, true
		}
		s, is := v.(string)
		if !is {
			return nil, false
		}
		return s, true
	}
	var okAll = true
	for i, name := range []string{"decider", "subject", "requestHash", "policyHash", "reasonCode", "nonce"} {
		labels := []int64{-70501, -70502, -70503, -70504, -70507, -70511}
		s, ok := text(labels[i])
		if !ok {
			okAll = false
		}
		out[name] = s
	}
	for _, item := range []struct {
		name  string
		label int64
	}{
		{"inputsHash", -70505}, {"ref", -70508}, {"effectHash", -70509}, {"prevRecordHash", -70512}, {"effectClass", -70513},
	} {
		v, ok := textOrNull(item.label)
		if !ok {
			okAll = false
		}
		out[item.name] = v
	}
	decision, ok := text(-70506)
	if !ok || (decision != "allow" && decision != "deny" && decision != "defer") {
		return nil, false
	}
	out["decision"] = decision
	ts, ok := m.Get(int64(-70510))
	n, isInt := ts.(int64)
	if !ok || !isInt || n < 0 || n > maxSafe {
		return nil, false
	}
	out["timestampMs"] = n
	if !okAll {
		return nil, false
	}
	if !hashRE.MatchString(out["requestHash"].(string)) || !hashRE.MatchString(out["policyHash"].(string)) {
		return nil, false
	}
	for _, name := range []string{"inputsHash", "effectHash", "prevRecordHash"} {
		if s, is := out[name].(string); is && !hashRE.MatchString(s) {
			return nil, false
		}
	}
	if decision == "allow" {
		ref, _ := out["ref"].(string)
		class, _ := out["effectClass"].(string)
		if ref == "" || out["effectHash"] == nil || class == "" {
			return nil, false
		}
	} else if out["effectHash"] != nil {
		return nil, false
	}
	return out, true
}

func sameValue(signed, presented any) bool {
	if signed == nil {
		return presented == nil
	}
	switch s := signed.(type) {
	case string:
		p, ok := presented.(string)
		return ok && p == s
	case int64:
		n, ok := safeInt(presented)
		return ok && n == s
	case bool:
		p, ok := presented.(bool)
		return ok && p == s
	default:
		return false
	}
}

type siblingForm struct {
	members      []string
	classic, pq  string
	policyMember string
	bounded      []string
	check        func(map[string]any, fullPin) bool
}

var inclusionForm = siblingForm{
	members:      []string{"statementHash", "index", "treeHead", "issuerPublicKeyPem", "coseHex", "alg", "treeSize", "witnessPqCoseHex"},
	classic:      "coseHex",
	pq:           "witnessPqCoseHex",
	policyMember: "witnessPolicy",
	check:        verifyInclusionClassic,
}

var counterForm = siblingForm{
	members:      []string{"encoding", "coseHex", "counterCoseHex", "counterPqCoseHex"},
	classic:      "counterCoseHex",
	pq:           "counterPqCoseHex",
	policyMember: "payeePolicy",
	bounded:      []string{"coseHex"},
	check:        verifyCounterClassic,
}

var trustMembers = map[string]bool{
	"policy": true, "receiptPairs": true, "checkpointPairs": true, "ed25519Spki": true, "mlDsa87Spki": true,
}

func verifySibling(evidence, policy any, named map[string]HybridPair, form siblingForm, contentType string, check func(map[string]any, fullPin) bool) HybridResult {
	pins, res := resolveFull(policy, named)
	if !res.OK {
		return res
	}
	obj, ok := asMap(evidence)
	if !ok {
		return fail("pq-suite-mismatch", "wrapper-type")
	}
	members := map[string]any{}
	memberSet := map[string]bool{}
	for _, name := range form.members {
		memberSet[name] = true
	}
	for key, value := range obj {
		if trustMembers[key] || key == form.policyMember {
			return fail("pq-suite-mismatch", "wrapper-members")
		}
		if memberSet[key] {
			members[key] = value
		}
	}
	for _, name := range form.bounded {
		if s, ok := members[name].(string); ok && utf16Units(s) > hexMax {
			return fail("pq-suite-mismatch", "classic-hex-too-long")
		}
	}
	classicHex, ok := members[form.classic].(string)
	if !ok || classicHex == "" {
		return fail("pq-suite-mismatch", "classic-hex-absent")
	}
	pqValue, hasPQ := members[form.pq]
	if !hasPQ {
		return fail("pq-signature-missing", "legacy-object")
	}
	if pqValue == "" {
		return fail("pq-signature-missing", "pq-absent")
	}
	pqHex, ok := pqValue.(string)
	if !ok {
		return fail("pq-signature-bad", "pq-hex-type")
	}
	wrapper := map[string]any{
		"hybrid":    int64(1),
		"receipt":   map[string]any{"coseHex": classicHex},
		"pqCoseHex": pqHex,
	}
	verdict, chosen := verifyEnvelope(wrapper, pins, contentType, nil)
	if !verdict.OK {
		return verdict
	}
	if !check(members, *chosen) {
		return fail("classic-signature-bad", "classic-record")
	}
	return HybridResult{OK: true}
}

func verifyInclusionClassic(members map[string]any, pin fullPin) bool {
	carried, ok := members["issuerPublicKeyPem"].(string)
	if !ok {
		return false
	}
	if alg, present := members["alg"]; present && alg != rfc9162Alg {
		return false
	}
	_, carriedDER, err := ed25519Key(carried)
	if err != nil || !bytes.Equal(carriedDER, pin.ed) {
		return false
	}
	coseHex, _ := members["coseHex"].(string)
	raw, detail := takeHex(coseHex, "classic-hex-too-long")
	if detail != "" {
		return false
	}
	msg, err := ParseSign1(raw)
	if err != nil || !edVerify(pin.ed, sigStructure(msg.Protected, msg.Payload), msg.Signature) {
		return false
	}
	if cty, _ := msg.Header.Get(int64(3)); cty != ctyInclusionCbor {
		return false
	}
	decoded, err := Decode(msg.Payload)
	payload, ok := decoded.(Map)
	if err != nil || !ok {
		return false
	}
	statement, ok1 := payload.Get(int64(1))
	index, ok2 := payload.Get(int64(2))
	head, ok3 := payload.Get(int64(3))
	ss, _ := statement.(string)
	hh, _ := head.(string)
	idx, isIdx := index.(int64)
	if !ok1 || !ok2 || !ok3 || !isIdx || idx < 0 || !hashRE.MatchString(ss) || !hashRE.MatchString(hh) {
		return false
	}
	if members["statementHash"] != ss || !sameValue(idx, members["index"]) || members["treeHead"] != hh {
		return false
	}
	n := len(payload)
	_, hasSize := payload.Get(int64(4))
	_, hasAlg := payload.Get(int64(5))
	if n == 3 {
		if hasSize || hasAlg {
			return false
		}
		_, presentedAlg := members["alg"]
		_, presentedSize := members["treeSize"]
		return !presentedAlg && !presentedSize
	}
	if n != 5 {
		return false
	}
	size, okS := payload.Get(int64(4))
	alg, okA := payload.Get(int64(5))
	sz, isSz := size.(int64)
	if !okS || !okA || !isSz || sz < 1 || sz > 0xffffffff || alg != rfc9162Alg {
		return false
	}
	return members["alg"] == rfc9162Alg && sameValue(sz, members["treeSize"])
}

func verifyCounterClassic(members map[string]any, pin fullPin) bool {
	if members["encoding"] != "cose" {
		return false
	}
	counterHex, ok1 := members["counterCoseHex"].(string)
	coseHex, ok2 := members["coseHex"].(string)
	if !ok1 || !ok2 || counterHex == "" || coseHex == "" {
		return false
	}
	raw, detail := takeHex(counterHex, "classic-hex-too-long")
	if detail != "" {
		return false
	}
	msg, err := ParseSign1(raw)
	if err != nil || !edVerify(pin.ed, sigStructure(msg.Protected, msg.Payload), msg.Signature) {
		return false
	}
	if cty, _ := msg.Header.Get(int64(3)); cty != ctyCounter {
		return false
	}
	decoded, err := Decode(msg.Payload)
	payload, ok := decoded.(Map)
	if err != nil || !ok {
		return false
	}
	bound, ok := payload.Get(int64(-70401))
	boundB, isB := bound.([]byte)
	issuer, detail := takeHex(coseHex, "classic-hex-too-long")
	if !ok || !isB || detail != "" {
		return false
	}
	return bytes.Equal(boundB, issuer)
}

func prepareClassic(evidence map[string]any) HybridResult {
	receipt, ok := asMap(evidence["receipt"])
	if !ok {
		return HybridResult{OK: true}
	}
	for key, value := range receipt {
		if key != "claims" && key != "coseHex" && key != "publicKeyPem" && key != "signature" {
			return blank("dispute-shape")
		}
		if key == "publicKeyPem" || key == "signature" {
			if _, ok := value.(string); !ok {
				return blank("dispute-shape")
			}
		}
	}
	return HybridResult{OK: true}
}

func verifyRecordOpening(opening map[string]any, groups [][]fullPin, held []string) HybridResult {
	if prepared := prepareClassic(opening); !prepared.OK {
		return prepared
	}
	verdict, pin := underRoots(opening, groups, ctyOpening)
	if !verdict.OK {
		return verdict
	}
	_, _, result := finishOpening(opening, pin, held)
	return result
}

func underRoots(evidence map[string]any, groups [][]fullPin, contentType string) (HybridResult, *fullPin) {
	last := fail("issuer-key-mismatch", "kid")
	for _, group := range groups {
		verdict, pin := verifyEnvelope(evidence, group, contentType, nil)
		if verdict.OK {
			return verdict, pin
		}
		if verdict.Code != "issuer-key-mismatch" || verdict.Detail != "kid" {
			return verdict, nil
		}
		last = verdict
	}
	return last, nil
}

func finishOpening(opening map[string]any, pin *fullPin, held []string) (openingBody, []byte, HybridResult) {
	receipt, ok := asMap(opening["receipt"])
	if !ok {
		return openingBody{}, nil, blank("dispute-shape")
	}
	coseHex, ok := receipt["coseHex"].(string)
	if !ok {
		return openingBody{}, nil, blank("dispute-shape")
	}
	msg, raw, code := readCose(coseHex, ctyOpening)
	if code != "" {
		return openingBody{}, nil, blank(code)
	}
	signed, code := openingFromPayload(msg.Payload)
	if code != "" {
		return openingBody{}, nil, blank(code)
	}
	presented, pcode := normalizeOpening(receipt["claims"], true, false)
	if pcode != "" || !sameOpening(presented, signed) {
		return openingBody{}, nil, blank("dispute-shape")
	}
	thumb, ok := thumbOf(pin.edPEM)
	if !ok || thumb != signed.opener {
		return openingBody{}, nil, blank("opener-mismatch")
	}
	heldSet := map[string]bool{}
	for _, item := range held {
		heldSet[item] = true
	}
	for _, item := range signed.hashes {
		if !heldSet[item] {
			return openingBody{}, nil, blank("receipt-unheld")
		}
	}
	return signed, raw, HybridResult{OK: true}
}

func readCose(coseHex, contentType string) (*Sign1, []byte, string) {
	if utf16Units(coseHex) > hexMax {
		return nil, nil, "cbor-too-large"
	}
	raw, detail := takeHex(coseHex, "cbor-too-large")
	if detail != "" {
		return nil, nil, detail
	}
	msg, err := ParseSign1(raw)
	if err != nil {
		return nil, nil, coseDetail(err)
	}
	if cty, _ := msg.Header.Get(int64(3)); cty != contentType {
		return nil, nil, "dispute-shape"
	}
	return msg, raw, ""
}

func verifyRecordRetention(statement, disclosure map[string]any, pins []fullPin) HybridResult {
	if prepared := prepareClassic(statement); !prepared.OK {
		return prepared
	}
	verdict, pin := verifyEnvelope(statement, pins, ctyRetention, nil)
	if !verdict.OK {
		return verdict
	}
	coseHex, ok := disclosureCose(disclosure)
	if !ok {
		return blank("dispute-shape")
	}
	disclosed, hash, code := readDisclosure(coseHex)
	if code != "" {
		return blank(code)
	}
	return retentionAgainst(statement, pin, disclosed, hash)
}

func disclosureCose(disclosure map[string]any) (string, bool) {
	receipt, ok := asMap(disclosure["receipt"])
	if !ok {
		return "", false
	}
	coseHex, ok := receipt["coseHex"].(string)
	return coseHex, ok
}

func readDisclosure(coseHex string) (disclosureBody, string, string) {
	msg, raw, code := readCose(coseHex, ctyDisclosure)
	if code != "" {
		return disclosureBody{}, "", code
	}
	body, code := disclosureFromPayload(msg.Payload, false)
	if code != "" {
		return disclosureBody{}, "", "dispute-shape"
	}
	sum := sha256.Sum256(raw)
	return body, hex.EncodeToString(sum[:]), ""
}

func retentionAgainst(statement map[string]any, pin *fullPin, disclosed disclosureBody, digest string) HybridResult {
	receipt, ok := asMap(statement["receipt"])
	if !ok {
		return blank("dispute-shape")
	}
	coseHex, ok := receipt["coseHex"].(string)
	if !ok {
		return blank("dispute-shape")
	}
	msg, _, code := readCose(coseHex, ctyRetention)
	if code != "" {
		return blank(code)
	}
	decoded, code := retentionFromPayload(msg.Payload)
	if code != "" {
		return blank(code)
	}
	presented, pcode := normalizeRetention(receipt["claims"], true)
	if pcode != "" || !sameRetention(presented, decoded) {
		return blank("dispute-shape")
	}
	if decoded.id != disclosed.id {
		return blank("retention-dispute-mismatch")
	}
	thumb, ok := thumbOf(pin.edPEM)
	if decoded.thumb != disclosed.recipient || !ok || thumb != decoded.thumb {
		return blank("retention-thumbprint-mismatch")
	}
	if !sameHash(decoded.disclosureHash, digest) {
		return blank("retention-record-hash")
	}
	if decoded.until > disclosed.until {
		return blank("retention-until-exceeded")
	}
	names := map[string]bool{}
	for _, row := range disclosed.rows {
		for _, name := range row.names {
			names[name] = true
		}
	}
	for _, name := range decoded.names {
		if !names[name] {
			return blank("retention-claim-undisclosed")
		}
	}
	return HybridResult{OK: true}
}

type statedRetention struct {
	ok      bool
	code    string
	body    retentionBody
	hasBody bool
}

func verifyRecordDispute(evidence, caller map[string]any, named map[string]HybridPair) DisputeReport {
	groups, arbiter, rootsRes := resolveRoots(caller["roots"], named)
	if !rootsRes.OK {
		return refused("hybrid-policy-invalid")
	}
	policy, polRes := resolveFull(caller["policy"], named)
	if !polRes.OK {
		return refused("hybrid-policy-invalid")
	}
	for _, key := range []string{"pins", "roots", "policy", "recipientPolicy"} {
		if _, ok := evidence[key]; ok {
			return refused("dispute-trust-not-input")
		}
	}
	opening, ok1 := asMap(evidence["opening"])
	disclosure, ok2 := asMap(evidence["disclosure"])
	held, ok3 := stringSlice(caller["heldReceiptHashes"])
	if !ok1 || !ok2 || !ok3 {
		return refused("dispute-shape")
	}
	disclosed, opened, code := verifyDisclosureHybrid(disclosure, opening, policy, groups, arbiter, held)
	if code != "" {
		return refused(code)
	}
	retention, present := evidence["retention"]
	if !present || retention == nil {
		return DisputeReport{OK: true, Guarantee: "conditional", Findings: []string{}, Warnings: []string{"recipient-retention-unstated"}}
	}
	recipient, hasRecipient := caller["recipientPolicy"]
	if !hasRecipient || recipient == nil {
		return refused("retention-signature")
	}
	pins, recRes := resolveFull(recipient, named)
	if !recRes.OK {
		return refused("retention-signature")
	}
	statement, ok := asMap(retention)
	if !ok {
		return refused("dispute-shape")
	}
	stated := statedHybrid(statement, disclosure, pins, disclosed)
	if !stated.ok && stated.code == "issuer-key-mismatch" {
		return refused("retention-signature")
	}
	return retentionReport(disclosed, opened, stated)
}

func verifyDisclosureHybrid(record, opening map[string]any, policy []fullPin, groups [][]fullPin, arbiter, held []string) (disclosureBody, openingBody, string) {
	verdict, _ := verifyEnvelope(record, policy, ctyDisclosure, disclosureClaimsOK)
	if !verdict.OK {
		return disclosureBody{}, openingBody{}, verdict.Code
	}
	coseHex, ok := disclosureCose(record)
	if !ok {
		return disclosureBody{}, openingBody{}, "dispute-shape"
	}
	msg, raw, code := readCose(coseHex, ctyDisclosure)
	if code != "" {
		return disclosureBody{}, openingBody{}, code
	}
	signed, code := disclosureFromPayload(msg.Payload, false)
	if code != "" {
		return disclosureBody{}, openingBody{}, code
	}
	if prepared := prepareClassic(opening); !prepared.OK {
		return disclosureBody{}, openingBody{}, prepared.Code
	}
	openVerdict, pin := underRoots(opening, groups, ctyOpening)
	if !openVerdict.OK {
		return disclosureBody{}, openingBody{}, openVerdict.Code
	}
	opened, openRaw, done := finishOpening(opening, pin, held)
	if !done.OK {
		return disclosureBody{}, openingBody{}, done.Code
	}
	sum := sha256.Sum256(openRaw)
	if !sameHash(signed.openingHash, hex.EncodeToString(sum[:])) {
		return disclosureBody{}, openingBody{}, "opening-unverified"
	}
	if refusal := bindDisclosure(signed, opened, allowedRecipients(opened, arbiter), held); refusal != "" {
		return disclosureBody{}, openingBody{}, refusal
	}
	_ = raw
	return signed, opened, ""
}

func disclosureClaimsOK(payload []byte, nested map[string]any) *HybridResult {
	if nested["encoding"] != "cose" {
		r := fail("pq-suite-mismatch", "encoding")
		return &r
	}
	presented, ok := asMap(nested["claims"])
	if !ok {
		r := fail("pq-suite-mismatch", "claims")
		return &r
	}
	signed, code := disclosureFromPayload(payload, true)
	if code != "" {
		r := fail("pq-suite-mismatch", "claims")
		return &r
	}
	got, gotCode := normalizeDisclosure(presented, true, true)
	if gotCode != "" || !sameDisclosure(got, signed) {
		r := fail("pq-suite-mismatch", "claims")
		return &r
	}
	return nil
}

func bindDisclosure(signed disclosureBody, opened openingBody, allowed map[string]bool, held []string) string {
	if signed.id != opened.id {
		return "dispute-id-mismatch"
	}
	if !allowed[signed.recipient] {
		return "recipient-not-party"
	}
	requested := map[string][]string{}
	for _, row := range opened.rows {
		requested[row.hash] = row.names
	}
	openHashes := map[string]bool{}
	for _, item := range opened.hashes {
		openHashes[item] = true
	}
	heldSet := map[string]bool{}
	for _, item := range held {
		heldSet[item] = true
	}
	for _, row := range signed.rows {
		if !openHashes[row.hash] || !heldSet[row.hash] {
			return "receipt-unheld"
		}
		for _, name := range row.names {
			if refusal := ClaimRefusal(name, requested[row.hash], opened.checks); refusal != "" {
				return refusal
			}
		}
	}
	return ""
}

func statedHybrid(statement, disclosure map[string]any, pins []fullPin, disclosed disclosureBody) statedRetention {
	if prepared := prepareClassic(statement); !prepared.OK {
		return statedRetention{code: prepared.Code}
	}
	verdict, pin := verifyEnvelope(statement, pins, ctyRetention, nil)
	if !verdict.OK {
		return statedRetention{code: verdict.Code}
	}
	coseHex, ok := disclosureCose(disclosure)
	if !ok {
		return statedRetention{code: "dispute-shape"}
	}
	decodedDisclosure, digest, code := readDisclosure(coseHex)
	if code != "" {
		return statedRetention{code: code}
	}
	if !sameDisclosure(decodedDisclosure, disclosed) {
		return statedRetention{code: "dispute-shape"}
	}
	result := retentionAgainst(statement, pin, disclosed, digest)
	body := retentionBody{}
	has := false
	if receipt, ok := asMap(statement["receipt"]); ok {
		if cose, ok := receipt["coseHex"].(string); ok {
			if msg, _, readCode := readCose(cose, ctyRetention); readCode == "" {
				if decoded, decCode := retentionFromPayload(msg.Payload); decCode == "" {
					body = decoded
					has = true
				}
			}
		}
	}
	if result.OK {
		return statedRetention{ok: true, body: body, hasBody: has}
	}
	if boundCodes[result.Code] {
		return statedRetention{code: result.Code, body: body, hasBody: has}
	}
	return statedRetention{code: result.Code}
}

func retentionReport(disclosed disclosureBody, opened openingBody, stated statedRetention) DisputeReport {
	if !stated.ok && (!boundCodes[stated.code] || !stated.hasBody) {
		return refused(stated.code)
	}
	if !stated.hasBody {
		return refused("dispute-shape")
	}
	readable := map[string]bool{}
	for _, name := range claimsReadBy(opened.checks) {
		readable[name] = true
	}
	var findings []string
	for _, name := range stated.body.names {
		if !readable[name] {
			findings = append(findings, "recipient-claims-exceed-check")
		}
	}
	if len(findings) > 0 {
		return DisputeReport{Guarantee: "unconditional", Findings: findings, Warnings: []string{}}
	}
	if !stated.ok {
		return refused(stated.code)
	}
	openChecks := map[string]bool{}
	for _, check := range opened.checks {
		openChecks[check] = true
	}
	for _, check := range stated.body.checks {
		if !openChecks[check] {
			return refused("retention-check-not-opened")
		}
	}
	return DisputeReport{OK: true, Guarantee: "unconditional", Findings: []string{}, Warnings: []string{}}
}

func decodeLoose(data []byte) (any, error) {
	if len(data) > maxInput {
		return nil, Refusal("cbor-too-large")
	}
	v, end, err := itemLoose(data, 0, 0)
	if err != nil {
		return nil, err
	}
	if end != len(data) {
		return nil, Refusal("cbor-trailing")
	}
	return v, nil
}

func itemLoose(data []byte, pos, depth int) (any, int, error) {
	if depth > maxDepth {
		return nil, pos, Refusal("cbor-too-deep")
	}
	if pos >= len(data) {
		return nil, pos, Refusal("cbor-eof")
	}
	head := data[pos]
	major, info := head>>5, head&0x1f
	pos++
	if major == 7 {
		switch info {
		case 20:
			return false, pos, nil
		case 21:
			return true, pos, nil
		case 22:
			return nil, pos, nil
		case 24:
			if pos >= len(data) {
				return nil, pos, Refusal("cbor-eof")
			}
			v := data[pos]
			pos++
			if v < 32 {
				return nil, pos, Refusal("cbor-non-deterministic")
			}
			return cborSimple(v), pos, nil
		default:
			return nil, pos, Refusal("cbor-unsupported")
		}
	}
	if major == 6 {
		return nil, pos, Refusal("cbor-unsupported")
	}
	arg, pos, err := argument(data, pos, info)
	if err != nil {
		return nil, pos, err
	}
	switch major {
	case 0:
		if arg > maxSafe {
			return nil, pos, Refusal("cbor-too-large")
		}
		return int64(arg), pos, nil
	case 1:
		if arg >= maxSafe {
			return nil, pos, Refusal("cbor-too-large")
		}
		return -1 - int64(arg), pos, nil
	case 2, 3:
		if arg > maxString {
			return nil, pos, Refusal("cbor-too-large")
		}
		if pos+int(arg) > len(data) {
			return nil, pos, Refusal("cbor-eof")
		}
		raw := append([]byte(nil), data[pos:pos+int(arg)]...)
		pos += int(arg)
		if major == 2 {
			return raw, pos, nil
		}
		if !utf8.Valid(raw) {
			return nil, pos, Refusal("cbor-invalid-text")
		}
		return string(raw), pos, nil
	case 4:
		if arg > maxItems {
			return nil, pos, Refusal("cbor-too-large")
		}
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			var v any
			v, pos, err = itemLoose(data, pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			out = append(out, v)
		}
		return out, pos, nil
	}
	if arg > maxItems {
		return nil, pos, Refusal("cbor-too-large")
	}
	out := make(Map, 0, arg)
	var previous []byte
	for i := uint64(0); i < arg; i++ {
		start := pos
		var k, v any
		k, pos, err = itemLoose(data, pos, depth+1)
		if err != nil {
			return nil, pos, err
		}
		encoded := data[start:pos]
		if previous != nil {
			switch c := bytes.Compare(encoded, previous); {
			case c == 0:
				return nil, pos, Refusal("cbor-duplicate-key")
			case c < 0:
				return nil, pos, Refusal("cbor-non-deterministic")
			}
		}
		previous = append([]byte(nil), encoded...)
		v, pos, err = itemLoose(data, pos, depth+1)
		if err != nil {
			return nil, pos, err
		}
		out = append(out, Pair{k, v})
	}
	return out, pos, nil
}
