package cedulon

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"unicode/utf16"
)

// Opening, disclosure record and recipient retention.
// Content types are application/cedulon-dispute-opening,
// application/cedulon-disclosure-record and application/cedulon-recipient-retention.
// Trust is the caller's pins and the configured receipt pair.

const (
	ctyOpening    = "application/cedulon-dispute-opening"
	ctyDisclosure = "application/cedulon-disclosure-record"
	ctyRetention  = "application/cedulon-recipient-retention"
	disputeRows   = 256
	disputeNames  = 32
)

var (
	openingLabels    = []int64{-70601, -70602, -70603, -70604, -70605, -70606}
	disclosureLabels = []int64{-70701, -70702, -70703, -70704, -70705, -70706, -70707}
	retentionLabels  = []int64{-70801, -70802, -70803, -70804, -70805, -70806}
	structuralClaims = map[string]bool{
		"policyHash": true, "manifestHash": true, "noManifest": true, "timestampMs": true,
		"nonce": true, "prevReceiptHash": true, "outcome": true,
	}
	claimNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,63}$`)
	boundCodes  = map[string]bool{"retention-until-exceeded": true, "retention-claim-undisclosed": true}
)

// DisputeCheckClaims is the redactable claim list of each control-field row.
var DisputeCheckClaims = map[string][]string{
	"chain":                  {},
	"window":                 {},
	"count":                  {},
	"totals":                 {"amount", "currency"},
	"checkpoint-head":        {},
	"checkpoint-chain":       {},
	"equivocation":           {},
	"manifest-terms":         {"amount", "currency", "payee"},
	"manifest-cover":         {},
	"manifest-pin":           {},
	"manifest-body":          {},
	"hash-grammar":           {},
	"ref-sieve":              {"x402PaymentRef"},
	"boundary":               {"amount", "currency", "x402PaymentRef"},
	"duplicate-ref":          {"x402PaymentRef"},
	"duplicate-nonce":        {"x402PaymentRef"},
	"step-8-match":           {"amount", "currency", "x402PaymentRef"},
	"step-8-completeness":    {"x402PaymentRef"},
	"repeated-ref":           {"amount", "currency", "x402PaymentRef"},
	"beneficiary":            {"payee"},
	"counterparty-unbound":   {},
	"countersign":            {"payee"},
	"delivery":               {},
	"aborted":                {},
	"extract-rows":           {},
	"extract-signature":      {},
	"extract-scope":          {},
	"issuer-pin":             {},
	"retention-audience":     {},
	"checkpoint-time-anchor": {},
	"extract-time-anchor":    {},
	"witness":                {},
	"receipt-payload":        {"amount", "currency", "payee", "payer", "x402PaymentRef"},
	"decision-match":         {},
	"decision-expects-row":   {},
	"decision-duplicate-ref": {},
	"decision-aggregate":     {},
	"decision-chain":         {},
	"decision-window":        {},
}

// OpeningResult is the verdict of one dispute opening.
type OpeningResult struct {
	OK   bool
	Code string
}

// DisclosureResult is the verdict of one disclosure record.
type DisclosureResult struct {
	OK   bool
	Code string
}

// DisputeReport is the dispute chain. Refused is empty when the report does not set it.
type DisputeReport struct {
	OK        bool
	Guarantee string
	Refused   string
	Findings  []string
	Warnings  []string
}

type openingBody struct {
	id, opener      string
	hashes, parties []string
	rows            []namedRow
	checks          []string
}

type disclosureBody struct {
	id, recipient, openingHash string
	hashes                     []string
	rows                       []namedRow
	created, until             int64
}

type retentionBody struct {
	thumb, id, disclosureHash string
	names, checks             []string
	until                     int64
}

type namedRow struct {
	hash  string
	names []string
}

type openedChain struct {
	body   openingBody
	digest string
}

type disclosedChain struct {
	body    disclosureBody
	opening openingBody
	cose    []byte
	digest  string
	pair    pin
}

// CheckName reports ok, unknown-check, or dispute-shape.
func CheckName(name string) string {
	if !textOK(name, 64) {
		return "dispute-shape"
	}
	if _, ok := DisputeCheckClaims[name]; !ok {
		return "unknown-check"
	}
	return "ok"
}

// ClaimRefusal is structural-claim, claim-not-requested, claim-outside-check, or empty when the claim may be disclosed.
func ClaimRefusal(name string, requested, checks []string) string {
	if structuralClaims[name] {
		return "structural-claim"
	}
	if !hasString(requested, name) {
		return "claim-not-requested"
	}
	if !hasString(claimsReadBy(checks), name) {
		return "claim-outside-check"
	}
	return ""
}

func claimsReadBy(checks []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, check := range checks {
		for _, name := range DisputeCheckClaims[check] {
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// VerifyOpening checks an opening under the pins and the held receipt hashes.
func VerifyOpening(opening, pins, held any) OpeningResult {
	body, digest, code := verifyOpening(opening, pins, held)
	if code != "" {
		return OpeningResult{Code: code}
	}
	_ = body
	_ = digest
	return OpeningResult{OK: true}
}

// VerifyDisclosure checks a disclosure record against its opening, policy, pins and held hashes.
func VerifyDisclosure(record, opening, policy, pins, held any) DisclosureResult {
	_, code := verifyDisclosure(record, opening, policy, pins, held)
	if code != "" {
		return DisclosureResult{Code: code}
	}
	return DisclosureResult{OK: true}
}

// VerifyDispute checks a dispute chain. present is false when retention is absent.
// A present nil retention is dispute-shape.
func VerifyDispute(opening, disclosure, pins, held, policy, retention any, present bool) DisputeReport {
	return verifyDispute(opening, disclosure, pins, held, policy, retention, present)
}

func refused(code string) DisputeReport {
	return DisputeReport{Guarantee: "conditional", Refused: code, Findings: []string{}, Warnings: []string{}}
}

func textOK(value string, limit int) bool {
	units := utf16.Encode([]rune(value))
	if len(units) < 1 || len(units) > limit {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || (r >= 0xD800 && r <= 0xDFFF) {
			return false
		}
	}
	return true
}

func hasString(list []string, name string) bool {
	for _, item := range list {
		if item == name {
			return true
		}
	}
	return false
}

func thumbOf(pem string) (string, bool) {
	_, der, err := ed25519Key(pem)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), true
}

func rootLists(pins any) ([]string, []string, []string, bool) {
	obj, ok := asMap(pins)
	if !ok {
		return nil, nil, nil, false
	}
	issuer, ok1 := copyPins(obj["issuerRootPem"])
	payee, ok2 := copyPins(obj["payeeRootPem"])
	arbiter, ok3 := copyPins(obj["arbiterPem"])
	if !ok1 || !ok2 || !ok3 {
		return nil, nil, nil, false
	}
	return issuer, payee, arbiter, true
}

func heldOf(v any) ([]string, bool) {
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

func stringSlice(v any) ([]string, bool) {
	switch list := v.(type) {
	case []string:
		return append([]string(nil), list...), true
	case []any:
		out := make([]string, len(list))
		for i, item := range list {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out[i] = s
		}
		return out, true
	default:
		return nil, false
	}
}

func disputeID(v any, allowEmpty bool) (string, string) {
	s, ok := v.(string)
	if !ok || s == "" {
		if allowEmpty && ok && s == "" {
			return "", ""
		}
		return "", "missing-dispute-id"
	}
	if !textOK(s, 256) {
		return "", "dispute-shape"
	}
	return s, ""
}

func keepSorted(raw []string, ordered bool) ([]string, bool) {
	sorted := sortedCopy(raw)
	if hasDup(sorted) || (ordered && !sameStrings(raw, sorted)) {
		return nil, false
	}
	if ordered {
		return raw, true
	}
	return sorted, true
}

func hashNames(v any, ordered bool) ([]string, string) {
	raw, ok := stringSlice(v)
	if !ok || len(raw) < 1 || len(raw) > disputeRows {
		return nil, "dispute-shape"
	}
	for _, item := range raw {
		if !hashRE.MatchString(item) {
			return nil, "malformed-receipt-hash"
		}
	}
	kept, ok := keepSorted(raw, ordered)
	if !ok {
		return nil, "dispute-shape"
	}
	return kept, ""
}

func thumbNames(v any, allowEmpty, ordered bool) ([]string, string) {
	raw, ok := stringSlice(v)
	if !ok {
		return nil, "dispute-shape"
	}
	if len(raw) == 0 && allowEmpty {
		return []string{}, ""
	}
	if len(raw) < 1 || len(raw) > disputeRows {
		return nil, "dispute-shape"
	}
	for _, item := range raw {
		if !hashRE.MatchString(item) {
			return nil, "malformed-thumbprint"
		}
	}
	kept, ok := keepSorted(raw, ordered)
	if !ok {
		return nil, "dispute-shape"
	}
	return kept, ""
}

func claimNames(v any, ordered bool) ([]string, string) {
	raw, ok := stringSlice(v)
	if !ok || len(raw) > disputeNames {
		return nil, "dispute-shape"
	}
	for _, item := range raw {
		if !claimNameRE.MatchString(item) {
			return nil, "dispute-shape"
		}
	}
	kept, ok := keepSorted(raw, ordered)
	if !ok {
		return nil, "dispute-shape"
	}
	return kept, ""
}

func checkNames(v any, ordered bool) ([]string, string) {
	raw, ok := stringSlice(v)
	if !ok || len(raw) > disputeRows {
		return nil, "dispute-shape"
	}
	for _, item := range raw {
		if !textOK(item, 64) {
			return nil, "dispute-shape"
		}
		if _, known := DisputeCheckClaims[item]; !known {
			return nil, "unknown-check"
		}
	}
	kept, ok := keepSorted(raw, ordered)
	if !ok {
		return nil, "dispute-shape"
	}
	return kept, ""
}

func sameRows(a, b []namedRow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].hash != b[i].hash || !sameStrings(a[i].names, b[i].names) {
			return false
		}
	}
	return true
}

func rowsOf(v any, hashes []string, ordered bool) ([]namedRow, string) {
	list, ok := v.([]any)
	if !ok || len(list) != len(hashes) {
		return nil, "dispute-shape"
	}
	out := make([]namedRow, len(list))
	for i, item := range list {
		obj, ok := asMap(item)
		if !ok {
			return nil, "dispute-shape"
		}
		digest, ok := obj["receiptHash"].(string)
		if !ok {
			return nil, "dispute-shape"
		}
		if !hashRE.MatchString(digest) {
			return nil, "malformed-receipt-hash"
		}
		names, code := claimNames(obj["claims"], ordered)
		if code != "" {
			return nil, code
		}
		out[i] = namedRow{digest, names}
	}
	orderedRows := append([]namedRow(nil), out...)
	sort.Slice(orderedRows, func(i, j int) bool { return orderedRows[i].hash < orderedRows[j].hash })
	for i := 1; i < len(orderedRows); i++ {
		if orderedRows[i].hash == orderedRows[i-1].hash {
			return nil, "dispute-shape"
		}
	}
	if ordered && !sameRows(out, orderedRows) {
		return nil, "dispute-shape"
	}
	seen := map[string]bool{}
	for _, row := range out {
		seen[row.hash] = true
	}
	for _, hash := range hashes {
		if !seen[hash] {
			return nil, "dispute-shape"
		}
	}
	if ordered {
		return out, ""
	}
	return orderedRows, ""
}

func normalizeOpening(v any, ordered, allowEmpty bool) (openingBody, string) {
	obj, ok := asMap(v)
	if !ok {
		return openingBody{}, "dispute-shape"
	}
	id, code := disputeID(obj["disputeId"], allowEmpty)
	if code != "" {
		return openingBody{}, code
	}
	hashes, code := hashNames(obj["receiptHashes"], ordered)
	if code != "" {
		return openingBody{}, code
	}
	opener, ok := obj["opener"].(string)
	if !ok || !hashRE.MatchString(opener) {
		return openingBody{}, "malformed-thumbprint"
	}
	parties, code := thumbNames(obj["parties"], true, ordered)
	if code != "" {
		return openingBody{}, code
	}
	rows, code := rowsOf(obj["claims"], hashes, ordered)
	if code != "" {
		return openingBody{}, code
	}
	checks, code := checkNames(obj["checks"], ordered)
	if code != "" {
		return openingBody{}, code
	}
	return openingBody{id, opener, hashes, parties, rows, checks}, ""
}

func sameOpening(a, b openingBody) bool {
	return a.id == b.id && a.opener == b.opener && sameStrings(a.hashes, b.hashes) && sameStrings(a.parties, b.parties) && sameStrings(a.checks, b.checks) && sameRows(a.rows, b.rows)
}

func normalizeDisclosure(v any, ordered, allowEmpty bool) (disclosureBody, string) {
	obj, ok := asMap(v)
	if !ok {
		return disclosureBody{}, "dispute-shape"
	}
	id, code := disputeID(obj["disputeId"], allowEmpty)
	if code != "" {
		return disclosureBody{}, code
	}
	recipient, ok := obj["recipient"].(string)
	if !ok || !hashRE.MatchString(recipient) {
		return disclosureBody{}, "malformed-thumbprint"
	}
	hashes, code := hashNames(obj["receiptHashes"], ordered)
	if code != "" {
		return disclosureBody{}, code
	}
	rows, code := rowsOf(obj["claims"], hashes, ordered)
	if code != "" {
		return disclosureBody{}, code
	}
	created, ok1 := asUint(obj["createdMs"])
	until, ok2 := asUint(obj["retentionUntilMs"])
	openingHash, ok3 := obj["openingHash"].(string)
	if !ok1 || !ok2 || !ok3 || !hashRE.MatchString(openingHash) {
		return disclosureBody{}, "dispute-shape"
	}
	return disclosureBody{id, recipient, openingHash, hashes, rows, created, until}, ""
}

func sameDisclosure(a, b disclosureBody) bool {
	return a.id == b.id && a.recipient == b.recipient && a.openingHash == b.openingHash && a.created == b.created && a.until == b.until && sameStrings(a.hashes, b.hashes) && sameRows(a.rows, b.rows)
}

func normalizeRetention(v any, ordered bool) (retentionBody, string) {
	obj, ok := asMap(v)
	if !ok {
		return retentionBody{}, "dispute-shape"
	}
	thumb, ok := obj["thumbprint"].(string)
	if !ok || !hashRE.MatchString(thumb) {
		return retentionBody{}, "malformed-thumbprint"
	}
	id, code := disputeID(obj["disputeId"], false)
	if code != "" {
		return retentionBody{}, code
	}
	names, code := claimNames(obj["claims"], ordered)
	if code != "" {
		return retentionBody{}, code
	}
	until, ok := asUint(obj["retentionUntilMs"])
	if !ok {
		return retentionBody{}, "dispute-shape"
	}
	checks, code := checkNames(obj["checks"], ordered)
	if code != "" {
		return retentionBody{}, code
	}
	digest, ok := obj["disclosureHash"].(string)
	if !ok || !hashRE.MatchString(digest) {
		return retentionBody{}, "dispute-shape"
	}
	return retentionBody{thumb, id, digest, names, checks, until}, ""
}

func sameRetention(a, b retentionBody) bool {
	return a.thumb == b.thumb && a.id == b.id && a.disclosureHash == b.disclosureHash && a.until == b.until && sameStrings(a.names, b.names) && sameStrings(a.checks, b.checks)
}

func cborMap(payload []byte) (Map, bool) {
	decoded, err := Decode(payload)
	if err != nil {
		return nil, false
	}
	m, ok := decoded.(Map)
	return m, ok
}

func labelSet(m Map, labels []int64) bool {
	if len(m) != len(labels) {
		return false
	}
	for _, label := range labels {
		if _, ok := m.Get(label); !ok {
			return false
		}
	}
	return true
}

func textList(v any) ([]string, bool) {
	return stringSlice(v)
}

func rowList(v any) ([]any, bool) {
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
		names, ok := textList(pair[1])
		if !ok {
			return nil, false
		}
		out[i] = map[string]any{"receiptHash": digest, "claims": names}
	}
	return out, true
}

func openingFromPayload(payload []byte) (openingBody, string) {
	m, ok := cborMap(payload)
	if !ok {
		return openingBody{}, "dispute-shape"
	}
	id, _ := m.Get(openingLabels[0])
	text, isText := id.(string)
	if !isText || text == "" {
		return openingBody{}, "missing-dispute-id"
	}
	if !labelSet(m, openingLabels) {
		return openingBody{}, "dispute-shape"
	}
	hashes, ok1 := textList(valueAt(m, openingLabels[1]))
	opener, ok2 := valueAt(m, openingLabels[2]).(string)
	parties, ok3 := textList(valueAt(m, openingLabels[3]))
	rows, ok4 := rowList(valueAt(m, openingLabels[4]))
	checks, ok5 := textList(valueAt(m, openingLabels[5]))
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return openingBody{}, "dispute-shape"
	}
	return normalizeOpening(map[string]any{
		"disputeId": text, "receiptHashes": hashes, "opener": opener, "parties": parties, "claims": rows, "checks": checks,
	}, true, false)
}

func disclosureFromPayload(payload []byte, allowEmpty bool) (disclosureBody, string) {
	m, ok := cborMap(payload)
	if !ok {
		return disclosureBody{}, "dispute-shape"
	}
	id, _ := m.Get(disclosureLabels[0])
	text, isText := id.(string)
	if !isText {
		return disclosureBody{}, "missing-dispute-id"
	}
	if text == "" && !allowEmpty {
		return disclosureBody{}, "missing-dispute-id"
	}
	if !labelSet(m, disclosureLabels) {
		return disclosureBody{}, "dispute-shape"
	}
	recipient, okR := valueAt(m, disclosureLabels[1]).(string)
	hashes, okH := textList(valueAt(m, disclosureLabels[2]))
	rows, okRows := rowList(valueAt(m, disclosureLabels[3]))
	openingHash, okHash := valueAt(m, disclosureLabels[6]).(string)
	created, okC := valueAt(m, disclosureLabels[4]).(int64)
	until, okU := valueAt(m, disclosureLabels[5]).(int64)
	if !okR || !okH || !okRows || !okHash || !okC || !okU {
		return disclosureBody{}, "dispute-shape"
	}
	return normalizeDisclosure(map[string]any{
		"disputeId": text, "recipient": recipient, "receiptHashes": hashes, "claims": rows,
		"createdMs": created, "retentionUntilMs": until, "openingHash": openingHash,
	}, true, allowEmpty)
}

func retentionFromPayload(payload []byte) (retentionBody, string) {
	m, ok := cborMap(payload)
	if !ok {
		return retentionBody{}, "dispute-shape"
	}
	id, _ := m.Get(retentionLabels[1])
	text, isText := id.(string)
	if !isText || text == "" {
		return retentionBody{}, "retention-dispute-mismatch"
	}
	if !labelSet(m, retentionLabels) {
		return retentionBody{}, "dispute-shape"
	}
	thumb, okT := valueAt(m, retentionLabels[0]).(string)
	names, okN := textList(valueAt(m, retentionLabels[2]))
	until, okU := valueAt(m, retentionLabels[3]).(int64)
	checks, okC := textList(valueAt(m, retentionLabels[4]))
	digest, okD := valueAt(m, retentionLabels[5]).(string)
	if !okT || !okN || !okU || !okC || !okD {
		return retentionBody{}, "dispute-shape"
	}
	return normalizeRetention(map[string]any{
		"thumbprint": thumb, "disputeId": text, "claims": names, "retentionUntilMs": until, "checks": checks, "disclosureHash": digest,
	}, true)
}

func verifyOpening(opening, pins, held any) (openingBody, string, string) {
	issuer, payee, arbiter, ok := rootLists(pins)
	heldList, heldOK := heldOf(held)
	obj, isObj := asMap(opening)
	if !ok || !heldOK || !isObj {
		return openingBody{}, "", "dispute-shape"
	}
	cose, coseOK := obj["coseHex"].(string)
	claims, claimsOK := asMap(obj["claims"])
	if !coseOK || !claimsOK {
		return openingBody{}, "", "dispute-shape"
	}
	msg, octets, code := readClassicUnits(cose, ctyOpening, "dispute-shape", true)
	if code != "" {
		return openingBody{}, "", code
	}
	signed, code := openingFromPayload(msg.Payload)
	if code != "" {
		return openingBody{}, "", code
	}
	presented, presentedCode := normalizeOpening(claims, true, false)
	if presentedCode != "" || !sameOpening(presented, signed) {
		return openingBody{}, "", "dispute-shape"
	}
	signer := ""
	for _, group := range [][]string{issuer, payee, arbiter} {
		for _, pem := range group {
			if classicOK(msg, pem, ctyOpening) {
				signer = pem
				break
			}
		}
		if signer != "" {
			break
		}
	}
	if signer == "" {
		return openingBody{}, "", "unpinned-signer"
	}
	thumb, thumbOK := thumbOf(signer)
	if !thumbOK {
		return openingBody{}, "", "dispute-shape"
	}
	if thumb != signed.opener {
		return openingBody{}, "", "opener-mismatch"
	}
	heldSet := map[string]bool{}
	for _, item := range heldList {
		heldSet[item] = true
	}
	for _, hash := range signed.hashes {
		if !heldSet[hash] {
			return openingBody{}, "", "receipt-unheld"
		}
	}
	sum := sha256.Sum256(octets)
	return signed, hex.EncodeToString(sum[:]), ""
}

func allowedRecipients(body openingBody, arbiters []string) map[string]bool {
	allowed := map[string]bool{body.opener: true}
	for _, party := range body.parties {
		allowed[party] = true
	}
	for _, pem := range arbiters {
		if thumb, ok := thumbOf(pem); ok {
			allowed[thumb] = true
		}
	}
	return allowed
}

func verifyDisclosure(record, opening, policy, pins, held any) (disclosedChain, string) {
	obj, ok := asMap(record)
	if !ok {
		return disclosedChain{}, "dispute-shape"
	}
	// The shape is read first, as the reference reads it; `claims` may be an
	// object or an array at this stage. Only then is an extra wrapper member
	// refused, before the hybrid check.
	_, hybridPresent := obj["hybrid"]
	_, receiptPresent := obj["receipt"]
	_, pqPresent := obj["pqCoseHex"]
	if !hybridPresent || !receiptPresent || !pqPresent {
		return disclosedChain{}, "dispute-shape"
	}
	if !isHybridOne(obj["hybrid"]) {
		return disclosedChain{}, "dispute-shape"
	}
	pqHex, pqOK := obj["pqCoseHex"].(string)
	receipt, recOK := asMap(obj["receipt"])
	if !pqOK || !recOK {
		return disclosedChain{}, "dispute-shape"
	}
	claims := receipt["claims"]
	switch claims.(type) {
	case map[string]any, *ord, []any:
	default:
		return disclosedChain{}, "dispute-shape"
	}
	if receipt["encoding"] != "cose" {
		return disclosedChain{}, "dispute-shape"
	}
	for _, name := range []string{"coseHex", "publicKeyPem", "signature"} {
		if _, isStr := receipt[name].(string); !isStr {
			return disclosedChain{}, "dispute-shape"
		}
	}
	for key := range obj {
		if key != "hybrid" && key != "receipt" && key != "pqCoseHex" {
			return disclosedChain{}, "pq-suite-mismatch"
		}
	}
	pairs, policyOK := policyPairs(policy)
	if !policyOK {
		return disclosedChain{}, "hybrid-policy-invalid"
	}
	if pqHex == "" {
		return disclosedChain{}, "pq-signature-missing"
	}
	if utf16Units(pqHex) > hexMax {
		return disclosedChain{}, "pq-signature-bad"
	}
	classicHex := receipt["coseHex"].(string)
	if utf16Units(classicHex) > hexMax {
		return disclosedChain{}, "pq-suite-mismatch"
	}
	msg, classicBytes, code := readClassicUnits(classicHex, "", "pq-suite-mismatch", false)
	if code != "" {
		return disclosedChain{}, code
	}
	pqMsg, code := pqSuiteUnits(classicBytes, msg, pqHex, ctyDisclosure)
	if code != "" {
		return disclosedChain{}, code
	}
	signed, code := disclosureFromPayload(msg.Payload, true)
	if code != "" {
		return disclosedChain{}, "pq-suite-mismatch"
	}
	presented, presentedCode := normalizeDisclosure(claims, true, true)
	if presentedCode != "" || !sameDisclosure(presented, signed) {
		return disclosedChain{}, "pq-suite-mismatch"
	}
	chosen, code := pqChosen(msg, pqMsg, pairs)
	if code != "" {
		return disclosedChain{}, code
	}
	if !VerifySign1DER(msg, chosen.ed, ctyDisclosure) {
		return disclosedChain{}, "classic-signature-bad"
	}
	if code = pqSignature(pqMsg, chosen.pq); code != "" {
		return disclosedChain{}, code
	}
	if signed.id == "" {
		return disclosedChain{}, "missing-dispute-id"
	}
	body, digest, code := verifyOpening(opening, pins, held)
	if code != "" || !sameHash(signed.openingHash, digest) {
		return disclosedChain{}, "opening-unverified"
	}
	if signed.id != body.id {
		return disclosedChain{}, "dispute-id-mismatch"
	}
	_, _, arbiters, rootsOK := rootLists(pins)
	if !rootsOK || !allowedRecipients(body, arbiters)[signed.recipient] {
		return disclosedChain{}, "recipient-not-party"
	}
	requested := map[string][]string{}
	for _, row := range body.rows {
		requested[row.hash] = row.names
	}
	openedHashes := map[string]bool{}
	for _, hash := range body.hashes {
		openedHashes[hash] = true
	}
	heldList, heldOK := heldOf(held)
	if !heldOK {
		return disclosedChain{}, "dispute-shape"
	}
	heldSet := map[string]bool{}
	for _, hash := range heldList {
		heldSet[hash] = true
	}
	for _, row := range signed.rows {
		if !openedHashes[row.hash] || !heldSet[row.hash] {
			return disclosedChain{}, "receipt-unheld"
		}
		for _, name := range row.names {
			if refusal := ClaimRefusal(name, requested[row.hash], body.checks); refusal != "" {
				return disclosedChain{}, refusal
			}
		}
	}
	sum := sha256.Sum256(classicBytes)
	return disclosedChain{signed, body, classicBytes, hex.EncodeToString(sum[:]), chosen}, ""
}

func sameHash(left, right string) bool {
	return hashRE.MatchString(left) && hashRE.MatchString(right) && left == right
}

func verifyRetention(statement any, bound disclosedChain) (retentionBody, string, bool) {
	obj, ok := asMap(statement)
	if !ok {
		return retentionBody{}, "dispute-shape", false
	}
	coseHex, ok1 := obj["coseHex"].(string)
	pem, ok2 := obj["publicKeyPem"].(string)
	claims, ok3 := asMap(obj["claims"])
	if !ok1 || !ok2 || !ok3 {
		return retentionBody{}, "dispute-shape", false
	}
	reopened, _, code := readClassicUnits(hex.EncodeToString(bound.cose), ctyDisclosure, "dispute-shape", false)
	if code != "" {
		return retentionBody{}, code, false
	}
	derived, code := disclosureFromPayload(reopened.Payload, false)
	if code != "" {
		return retentionBody{}, "dispute-shape", false
	}
	sum := sha256.Sum256(bound.cose)
	digest := hex.EncodeToString(sum[:])
	if !sameHash(digest, bound.digest) {
		return retentionBody{}, "retention-record-hash", false
	}
	if !sameDisclosure(derived, bound.body) {
		return retentionBody{}, "dispute-shape", false
	}
	msg, _, code := readClassicUnits(coseHex, ctyRetention, "dispute-shape", true)
	if code != "" {
		return retentionBody{}, code, false
	}
	decoded, code := retentionFromPayload(msg.Payload)
	if code != "" {
		return retentionBody{}, code, false
	}
	presented, presentedCode := normalizeRetention(claims, true)
	if presentedCode != "" || !sameRetention(presented, decoded) {
		return retentionBody{}, "dispute-shape", false
	}
	if decoded.id != derived.id {
		return retentionBody{}, "retention-dispute-mismatch", false
	}
	if decoded.thumb != derived.recipient {
		return retentionBody{}, "retention-thumbprint-mismatch", false
	}
	if !classicOK(msg, pem, ctyRetention) {
		return retentionBody{}, "retention-signature", false
	}
	thumb, thumbOK := thumbOf(pem)
	if !thumbOK || thumb != decoded.thumb {
		return retentionBody{}, "retention-thumbprint-mismatch", false
	}
	if !sameHash(decoded.disclosureHash, digest) {
		return retentionBody{}, "retention-record-hash", false
	}
	if decoded.until > derived.until {
		return decoded, "retention-until-exceeded", true
	}
	disclosed := map[string]bool{}
	for _, row := range derived.rows {
		for _, name := range row.names {
			disclosed[name] = true
		}
	}
	for _, name := range decoded.names {
		if !disclosed[name] {
			return decoded, "retention-claim-undisclosed", true
		}
	}
	return decoded, "", true
}

func verifyDispute(opening, disclosure, pins, held, policy, retention any, present bool) DisputeReport {
	disclosed, code := verifyDisclosure(disclosure, opening, policy, pins, held)
	if code != "" {
		return refused(code)
	}
	if !present {
		return DisputeReport{OK: true, Guarantee: "conditional", Findings: []string{}, Warnings: []string{"recipient-retention-unstated"}}
	}
	stated, code, kept := verifyRetention(retention, disclosed)
	if code != "" && (!boundCodes[code] || !kept) {
		return refused(code)
	}
	if !kept {
		return refused("dispute-shape")
	}
	readable := map[string]bool{}
	for _, name := range claimsReadBy(disclosed.opening.checks) {
		readable[name] = true
	}
	var findings []string
	for _, name := range stated.names {
		if !readable[name] {
			findings = append(findings, "recipient-claims-exceed-check")
		}
	}
	if len(findings) > 0 {
		return DisputeReport{Guarantee: "unconditional", Findings: findings, Warnings: []string{}}
	}
	if code != "" {
		return refused(code)
	}
	opened := map[string]bool{}
	for _, check := range disclosed.opening.checks {
		opened[check] = true
	}
	for _, check := range stated.checks {
		if !opened[check] {
			return refused("retention-check-not-opened")
		}
	}
	return DisputeReport{OK: true, Guarantee: "unconditional", Findings: []string{}, Warnings: []string{}}
}
