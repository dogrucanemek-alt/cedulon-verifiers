package cedulon

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"unicode/utf16"
)

// ErasureResult is the verdict of one erasure record. Code is empty when the record is accepted.
type ErasureResult struct {
	OK   bool
	Code string
}

const (
	ctyErasure   = "application/cedulon-erasure-record"
	erasureRows  = 256
	erasureNames = 32
	labelHashes  = int64(-70901)
	labelClaims  = int64(-70902)
	labelAt      = int64(-70903)
	labelBasis   = int64(-70904)
	labelSigner  = int64(-70905)
)

var (
	erasableNames = map[string]bool{
		"amount": true, "currency": true, "payee": true, "payer": true, "x402PaymentRef": true,
	}
	erasureBases = map[string]bool{"retention-ended": true, "subject-request": true}
)

type erasureClaims struct {
	hashes []string
	rows   []erasureRow
	at     int64
	basis  string
	signer string
}

type erasureRow struct {
	hash  string
	names []string
}

// Verify checks an erasure record. issuerPins is one PEM string or a list of them.
// hybridPolicy is the policy object (mode, issuerId, receiptPairs, checkpointPairs),
// decoded with UseNumber so a version or erasedAtMs stays a json.Number.
// Check order: shape, classic COSE, signed and presented claims, classic pin,
// SPKI thumbprint, then the hybrid pair and the PQ half.
func Verify(record any, issuerPins any, hybridPolicy any) ErasureResult {
	receipt, pqHex, ok := erasureSnapshot(record)
	if !ok {
		return ErasureResult{Code: "erasure-shape"}
	}
	pins, ok := copyPins(issuerPins)
	if !ok {
		return ErasureResult{Code: "erasure-shape"}
	}
	opened, classicBytes, code := readClassic(receipt["coseHex"])
	if code != "" {
		return ErasureResult{Code: code}
	}
	decoded, code := fromPayload(opened.Payload)
	if code != "" {
		return ErasureResult{Code: code}
	}
	presented := normalizeErasure(receipt["claims"], true)
	if presented == nil || !sameErasure(presented, decoded) {
		return ErasureResult{Code: "erasure-shape"}
	}
	var signer string
	for _, pem := range pins {
		if classicOK(opened, pem) {
			signer = pem
			break
		}
	}
	if signer == "" {
		return ErasureResult{Code: "unpinned-signer"}
	}
	_, der, err := ed25519Key(signer)
	if err != nil {
		return ErasureResult{Code: "erasure-shape"}
	}
	sum := sha256.Sum256(der)
	if hex.EncodeToString(sum[:]) != decoded.signer {
		return ErasureResult{Code: "signer-mismatch"}
	}
	pairs, ok := policyPairs(hybridPolicy)
	if !ok {
		return ErasureResult{Code: "hybrid-policy-invalid"}
	}
	if code = pqHalf(classicBytes, opened, pqHex, pairs); code != "" {
		return ErasureResult{Code: code}
	}
	return ErasureResult{OK: true}
}

func erasureSnapshot(record any) (map[string]any, string, bool) {
	obj, ok := record.(map[string]any)
	if !ok {
		return nil, "", false
	}
	for k := range obj {
		if k != "hybrid" && k != "receipt" && k != "pqCoseHex" {
			return nil, "", false
		}
	}
	if _, present := obj["hybrid"]; !present || !isHybridOne(obj["hybrid"]) {
		return nil, "", false
	}
	if _, present := obj["receipt"]; !present {
		return nil, "", false
	}
	if pq, present := obj["pqCoseHex"]; present {
		if _, ok := pq.(string); !ok {
			return nil, "", false
		}
	}
	pq, _ := obj["pqCoseHex"].(string)
	receipt, ok := obj["receipt"].(map[string]any)
	if !ok || !exactKeys(receipt, "claims", "coseHex", "publicKeyPem", "encoding", "signature") {
		return nil, "", false
	}
	if _, ok := receipt["claims"].(map[string]any); !ok {
		return nil, "", false
	}
	for _, name := range []string{"coseHex", "publicKeyPem", "signature"} {
		if _, ok := receipt[name].(string); !ok {
			return nil, "", false
		}
	}
	if receipt["encoding"] != "cose" {
		return nil, "", false
	}
	return receipt, pq, true
}

func isHybridOne(v any) bool {
	n, ok := v.(json.Number)
	return ok && sameNumber(n, 1)
}

func copyPins(v any) ([]string, bool) {
	if s, ok := v.(string); ok {
		return []string{s}, true
	}
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

func exactKeys(m map[string]any, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func asUint(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		if n < 0 || n > maxSafe {
			return 0, false
		}
		return n, true
	case json.Number:
		f, err := strconv.ParseFloat(string(n), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f != math.Trunc(f) || f < 0 || f > float64(maxSafe) {
			return 0, false
		}
		return int64(f), true
	default:
		return 0, false
	}
}

func stringsOf(v any, low, high int) ([]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) < low || len(list) > high {
		return nil, false
	}
	out := make([]string, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hasDup(sorted []string) bool {
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return true
		}
	}
	return false
}

func hashList(v any, ordered bool) ([]string, bool) {
	raw, ok := stringsOf(v, 1, erasureRows)
	if !ok {
		return nil, false
	}
	for _, item := range raw {
		if !hashRE.MatchString(item) {
			return nil, false
		}
	}
	orderedRows := sortedCopy(raw)
	if hasDup(orderedRows) || (ordered && !sameStrings(raw, orderedRows)) {
		return nil, false
	}
	if ordered {
		return raw, true
	}
	return orderedRows, true
}

func nameList(v any, ordered bool) ([]string, bool) {
	raw, ok := stringsOf(v, 1, erasureNames)
	if !ok {
		return nil, false
	}
	for _, item := range raw {
		if !erasableNames[item] {
			return nil, false
		}
	}
	orderedRows := sortedCopy(raw)
	if hasDup(orderedRows) || (ordered && !sameStrings(raw, orderedRows)) {
		return nil, false
	}
	if ordered {
		return raw, true
	}
	return orderedRows, true
}

func claimRows(v any, hashes []string, ordered bool) ([]erasureRow, bool) {
	list, ok := v.([]any)
	if !ok || len(list) != len(hashes) {
		return nil, false
	}
	out := make([]erasureRow, len(list))
	for i, item := range list {
		row, ok := item.(map[string]any)
		if !ok || !exactKeys(row, "receiptHash", "claims") {
			return nil, false
		}
		digest, ok := row["receiptHash"].(string)
		if !ok || !hashRE.MatchString(digest) {
			return nil, false
		}
		names, ok := nameList(row["claims"], ordered)
		if !ok {
			return nil, false
		}
		out[i] = erasureRow{digest, names}
	}
	return finishRows(out, hashes, ordered)
}

func finishRows(out []erasureRow, hashes []string, ordered bool) ([]erasureRow, bool) {
	orderedRows := append([]erasureRow(nil), out...)
	sort.Slice(orderedRows, func(i, j int) bool { return orderedRows[i].hash < orderedRows[j].hash })
	for i := 1; i < len(orderedRows); i++ {
		if orderedRows[i].hash == orderedRows[i-1].hash {
			return nil, false
		}
	}
	if ordered {
		for i := range out {
			if out[i].hash != orderedRows[i].hash || !sameStrings(out[i].names, orderedRows[i].names) {
				return nil, false
			}
		}
	}
	seen := map[string]bool{}
	for _, row := range orderedRows {
		seen[row.hash] = true
	}
	for _, digest := range hashes {
		if !seen[digest] {
			return nil, false
		}
	}
	if ordered {
		return out, true
	}
	return orderedRows, true
}

func normalizeErasure(value any, ordered bool) *erasureClaims {
	obj, ok := value.(map[string]any)
	if !ok || !exactKeys(obj, "receiptHashes", "claims", "erasedAtMs", "basis", "signer") {
		return nil
	}
	hashes, ok := hashList(obj["receiptHashes"], ordered)
	if !ok {
		return nil
	}
	rows, ok := claimRows(obj["claims"], hashes, ordered)
	if !ok {
		return nil
	}
	at, atOK := asUint(obj["erasedAtMs"])
	basis, basisOK := obj["basis"].(string)
	signer, signerOK := obj["signer"].(string)
	if !atOK || !basisOK || !erasureBases[basis] || !signerOK || !hashRE.MatchString(signer) {
		return nil
	}
	return &erasureClaims{hashes, rows, at, basis, signer}
}

func sameErasure(left, right *erasureClaims) bool {
	if left.at != right.at || left.basis != right.basis || left.signer != right.signer {
		return false
	}
	if !sameStrings(left.hashes, right.hashes) || len(left.rows) != len(right.rows) {
		return false
	}
	for i := range left.rows {
		if left.rows[i].hash != right.rows[i].hash || !sameStrings(left.rows[i].names, right.rows[i].names) {
			return false
		}
	}
	return true
}

func textAny(v any) ([]any, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	for _, item := range list {
		if _, ok := item.(string); !ok {
			return nil, false
		}
	}
	return list, true
}

func rowAny(v any) ([]any, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]any, len(list))
	for i, item := range list {
		pair, ok := item.([]any)
		if !ok || len(pair) != 2 {
			return nil, false
		}
		digest, ok := pair[0].(string)
		if !ok {
			return nil, false
		}
		names, ok := textAny(pair[1])
		if !ok {
			return nil, false
		}
		out[i] = map[string]any{"receiptHash": digest, "claims": names}
	}
	return out, true
}

func exactLabels(m Map) bool {
	if len(m) != 5 {
		return false
	}
	want := map[int64]bool{
		labelHashes: true, labelClaims: true, labelAt: true, labelBasis: true, labelSigner: true,
	}
	seen := map[int64]bool{}
	for _, p := range m {
		k, ok := p.Key.(int64)
		if !ok || !want[k] || seen[k] {
			return false
		}
		seen[k] = true
	}
	return len(seen) == 5
}

func fromPayload(payload []byte) (*erasureClaims, string) {
	decoded, err := Decode(payload)
	if err != nil {
		if r, ok := err.(Refusal); ok && r == "cbor-too-large" {
			return nil, "cbor-too-large"
		}
		return nil, "erasure-shape"
	}
	m, ok := decoded.(Map)
	if !ok || !exactLabels(m) {
		return nil, "erasure-shape"
	}
	hashes, ok1 := textAny(valueAt(m, labelHashes))
	rows, ok2 := rowAny(valueAt(m, labelClaims))
	basis, okb := valueAt(m, labelBasis).(string)
	signer, oks := valueAt(m, labelSigner).(string)
	at, oka := valueAt(m, labelAt).(int64)
	if !ok1 || !ok2 || !okb || !oks || !oka {
		return nil, "erasure-shape"
	}
	normalized := normalizeErasure(map[string]any{
		"receiptHashes": hashes,
		"claims":        rows,
		"erasedAtMs":    at,
		"basis":         basis,
		"signer":        signer,
	}, true)
	if normalized == nil {
		return nil, "erasure-shape"
	}
	return normalized, ""
}

func valueAt(m Map, key int64) any {
	v, _ := m.Get(key)
	return v
}

func refusalCode(err error) string {
	if r, ok := err.(Refusal); ok && r == "cbor-too-large" {
		return "cbor-too-large"
	}
	return "erasure-shape"
}

func readClassic(coseHex any) (*Sign1, []byte, string) {
	s, ok := coseHex.(string)
	if !ok {
		return nil, nil, "erasure-shape"
	}
	if len(s) > hexMax {
		return nil, nil, "cbor-too-large"
	}
	octets, err := HexBytes(s)
	if err != nil {
		return nil, nil, "erasure-shape"
	}
	msg, err := ParseSign1(octets)
	if err != nil {
		return nil, nil, refusalCode(err)
	}
	if !headerTypesOK(msg.Header) {
		return nil, nil, "erasure-shape"
	}
	if cty, _ := msg.Header.Get(int64(3)); cty != ctyErasure {
		return nil, nil, "erasure-shape"
	}
	return msg, octets, ""
}

func classicOK(msg *Sign1, pem string) bool {
	alg, _ := msg.Header.Get(int64(1))
	if alg != int64(-19) {
		return false
	}
	return VerifySign1(msg, pem, ctyErasure)
}

func issuerOK(v any) bool {
	// UTF-16 code units, the same length and per-unit check as the reference.
	s, ok := v.(string)
	if !ok {
		return false
	}
	units := utf16.Encode([]rune(s))
	if len(units) < 1 || len(units) > 256 {
		return false
	}
	for _, c := range units {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func rolePairs(value any, kids *[2]map[string]string) ([]pin, bool) {
	list, ok := value.([]any)
	if !ok || len(list) < 1 || len(list) > 32 {
		return nil, false
	}
	out := make([]pin, 0, len(list))
	for _, entry := range list {
		obj, ok := entry.(map[string]any)
		if !ok || !exactKeys(obj, "ed25519Spki", "mlDsa87Spki") {
			return nil, false
		}
		edText, ok1 := obj["ed25519Spki"].(string)
		pqText, ok2 := obj["mlDsa87Spki"].(string)
		if !ok1 || !ok2 {
			return nil, false
		}
		ed, err1 := publicValueDER(edText)
		pq, err2 := publicValueDER(pqText)
		if err1 != nil || err2 != nil || !canonicalSPKI(ed, false) || !canonicalSPKI(pq, true) {
			return nil, false
		}
		for i, der := range [][]byte{ed, pq} {
			kid := string(kidOf(der))
			if prev, seen := kids[i][kid]; seen && prev != string(der) {
				return nil, false
			}
			kids[i][kid] = string(der)
		}
		out = append(out, pin{ed, pq})
	}
	return out, true
}

func policyPairs(policy any) ([]pin, bool) {
	obj, ok := policy.(map[string]any)
	if !ok || !exactKeys(obj, "mode", "issuerId", "receiptPairs", "checkpointPairs") {
		return nil, false
	}
	if obj["mode"] != "hybrid" || !issuerOK(obj["issuerId"]) {
		return nil, false
	}
	kids := [2]map[string]string{{}, {}}
	receipt, ok := rolePairs(obj["receiptPairs"], &kids)
	if !ok {
		return nil, false
	}
	if _, ok := rolePairs(obj["checkpointPairs"], &kids); !ok {
		return nil, false
	}
	return receipt, true
}

func pqHalf(classicBytes []byte, classic *Sign1, pqHex string, pairs []pin) string {
	if pqHex == "" {
		return "pq-signature-missing"
	}
	if len(pqHex) > hexMax {
		return "pq-signature-bad"
	}
	octets, err := HexBytes(pqHex)
	if err != nil {
		return "pq-signature-bad"
	}
	opened, err := ParseSign1(octets)
	if err != nil || !headerTypesOK(opened.Header) {
		return "pq-signature-bad"
	}
	classicAllowed := map[any]bool{int64(1): true, int64(2): true, int64(3): true, int64(4): true}
	pqAllowed := map[any]bool{int64(1): true, int64(2): true, int64(3): true, int64(4): true, pairLabel: true}
	if _, present := opened.Header.Get(pairLabel); !present || !labelsWithin(classic.Header, classicAllowed) || !labelsWithin(opened.Header, pqAllowed) {
		return "pq-suite-mismatch"
	}
	if a, _ := classic.Header.Get(int64(1)); a != int64(-19) {
		return "pq-suite-mismatch"
	}
	if a, _ := opened.Header.Get(int64(1)); a != int64(-50) {
		return "pq-suite-mismatch"
	}
	if c, _ := classic.Header.Get(int64(3)); c != ctyErasure {
		return "pq-suite-mismatch"
	}
	if c, _ := opened.Header.Get(int64(3)); c != ctyErasure {
		return "pq-suite-mismatch"
	}
	if !bytes.Equal(opened.Payload, classic.Payload) {
		return "pq-suite-mismatch"
	}
	digest := sha512.Sum384(classicBytes)
	want := Encode([]any{int64(1), []any{int64(-19), int64(-50)}, digest[:]})
	pair, _ := opened.Header.Get(pairLabel)
	if got, ok := encodeDecoded(pair); !ok || !bytes.Equal(got, want) {
		return "pq-suite-mismatch"
	}
	ck, _ := classic.Header.Get(int64(4))
	qk, _ := opened.Header.Get(int64(4))
	ckb, ok1 := ck.([]byte)
	qkb, ok2 := qk.([]byte)
	var chosen *pin
	if ok1 && ok2 {
		for i := range pairs {
			if bytes.Equal(kidOf(pairs[i].ed), ckb) && bytes.Equal(kidOf(pairs[i].pq), qkb) {
				chosen = &pairs[i]
				break
			}
		}
	}
	if chosen == nil {
		return "issuer-key-mismatch"
	}
	if len(opened.Signature) != mldsa.MLDSA87SignatureSize {
		return "pq-signature-bad"
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), chosen.pq[22:])
	if err != nil || mldsa.Verify(pub, sigStructure(opened.Protected, opened.Payload), opened.Signature, nil) != nil {
		return "pq-signature-bad"
	}
	return ""
}
