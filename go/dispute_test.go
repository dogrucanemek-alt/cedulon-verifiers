package cedulon

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func loadDispute(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "dispute-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var file map[string]any
	if err := dec.Decode(&file); err != nil {
		t.Fatal(err)
	}
	return file
}

func disputeCases(t *testing.T) []map[string]any {
	t.Helper()
	raw := loadDispute(t)["cases"].([]any)
	out := make([]map[string]any, len(raw))
	for i, item := range raw {
		out[i] = item.(map[string]any)
	}
	if len(out) != 45 {
		t.Fatalf("dispute cases: %d", len(out))
	}
	return out
}

func caseByID(t *testing.T, id string) map[string]any {
	t.Helper()
	for _, c := range disputeCases(t) {
		if c["id"] == id {
			return c
		}
	}
	t.Fatalf("missing case %s", id)
	return nil
}

func cloneValue(t *testing.T, v any) any {
	t.Helper()
	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func stringList(v any) []string {
	if v == nil {
		return nil
	}
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, len(list))
		for i, item := range list {
			out[i] = item.(string)
		}
		return out
	default:
		return nil
	}
}

func sameMultiset(got, want []string) bool {
	if got == nil {
		got = []string{}
	}
	if want == nil {
		want = []string{}
	}
	if len(got) != len(want) {
		return false
	}
	a := append([]string(nil), got...)
	b := append([]string(nil), want...)
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func checkVerdict(t *testing.T, id string, ok bool, code string, expected map[string]any) {
	t.Helper()
	want, _ := expected["ok"].(bool)
	if ok != want {
		t.Errorf("%s: ok %v code %s, reference %v", id, ok, code, want)
	}
	if want {
		if code != "" {
			t.Errorf("%s: accepted result carries %s", id, code)
		}
		return
	}
	if code != expected["code"] {
		t.Errorf("%s: code %s, reference %s", id, code, expected["code"])
	}
}

func checkReport(t *testing.T, id string, report DisputeReport, expected map[string]any) {
	t.Helper()
	want, _ := expected["ok"].(bool)
	if report.OK != want {
		t.Errorf("%s: ok %v refused %s, reference %v", id, report.OK, report.Refused, want)
	}
	if report.Guarantee != expected["guarantee"] {
		t.Errorf("%s: guarantee %s, reference %s", id, report.Guarantee, expected["guarantee"])
	}
	if refused, present := expected["refused"]; present {
		if report.Refused != refused {
			t.Errorf("%s: refused %s, reference %s", id, report.Refused, refused)
		}
	} else if report.Refused != "" {
		t.Errorf("%s: unexpected refused %s", id, report.Refused)
	}
	if !sameMultiset(report.Findings, stringList(expected["findings"])) {
		t.Errorf("%s: findings %v, reference %v", id, report.Findings, expected["findings"])
	}
	if !sameMultiset(report.Warnings, stringList(expected["warnings"])) {
		t.Errorf("%s: warnings %v, reference %v", id, report.Warnings, expected["warnings"])
	}
}

func callDispute(c map[string]any, opening, disclosure, policy any, withRetention bool) DisputeReport {
	if withRetention {
		return VerifyDispute(opening, disclosure, c["pins"], c["heldReceiptHashes"], policy, c["retention"], true)
	}
	return VerifyDispute(opening, disclosure, c["pins"], c["heldReceiptHashes"], policy, nil, false)
}

func TestDisputeMainResults(t *testing.T) {
	for _, c := range disputeCases(t) {
		id := c["id"].(string)
		expected := c["expected"].(map[string]any)
		switch c["kind"] {
		case "opening":
			r := VerifyOpening(c["opening"], c["pins"], c["heldReceiptHashes"])
			checkVerdict(t, id, r.OK, r.Code, expected)
		case "disclosure":
			r := VerifyDisclosure(c["disclosure"], c["opening"], c["policy"], c["pins"], c["heldReceiptHashes"])
			checkVerdict(t, id, r.OK, r.Code, expected)
		default:
			_, present := c["retention"]
			report := callDispute(c, c["opening"], c["disclosure"], c["policy"], present)
			checkReport(t, id, report, expected)
		}
	}
}

func TestDisputeOpeningChainReports(t *testing.T) {
	n := 0
	for _, c := range disputeCases(t) {
		if c["kind"] != "opening" {
			continue
		}
		n++
		chain := c["chain"].(map[string]any)
		report := callDispute(c, c["opening"], chain["disclosure"], chain["policy"], false)
		checkReport(t, c["id"].(string)+" chain", report, chain["report"].(map[string]any))
	}
	if n != 12 {
		t.Errorf("opening chain reports: %d", n)
	}
}

func expectedClaims() map[string][]string {
	empty := []string{}
	return map[string][]string{
		"chain":                  empty,
		"window":                 empty,
		"count":                  empty,
		"totals":                 {"amount", "currency"},
		"checkpoint-head":        empty,
		"checkpoint-chain":       empty,
		"equivocation":           empty,
		"manifest-terms":         {"amount", "currency", "payee"},
		"manifest-cover":         empty,
		"manifest-pin":           empty,
		"manifest-body":          empty,
		"hash-grammar":           empty,
		"ref-sieve":              {"x402PaymentRef"},
		"boundary":               {"amount", "currency", "x402PaymentRef"},
		"duplicate-ref":          {"x402PaymentRef"},
		"duplicate-nonce":        {"x402PaymentRef"},
		"step-8-match":           {"amount", "currency", "x402PaymentRef"},
		"step-8-completeness":    {"x402PaymentRef"},
		"repeated-ref":           {"amount", "currency", "x402PaymentRef"},
		"beneficiary":            {"payee"},
		"counterparty-unbound":   empty,
		"countersign":            {"payee"},
		"delivery":               empty,
		"aborted":                empty,
		"extract-rows":           empty,
		"extract-signature":      empty,
		"extract-scope":          empty,
		"issuer-pin":             empty,
		"retention-audience":     empty,
		"checkpoint-time-anchor": empty,
		"extract-time-anchor":    empty,
		"witness":                empty,
		"receipt-payload":        {"amount", "currency", "payee", "payer", "x402PaymentRef"},
		"decision-match":         empty,
		"decision-expects-row":   empty,
		"decision-duplicate-ref": empty,
		"decision-aggregate":     empty,
		"decision-chain":         empty,
		"decision-window":        empty,
	}
}

func TestDisputeControlTable(t *testing.T) {
	want := expectedClaims()
	if len(DisputeCheckClaims) != 39 || len(want) != 39 {
		t.Fatalf("control table: got %d want %d", len(DisputeCheckClaims), len(want))
	}
	for name, claims := range want {
		got, ok := DisputeCheckClaims[name]
		if !ok || !reflect.DeepEqual(got, claims) {
			t.Errorf("row %s: %v", name, got)
		}
		if CheckName(name) != "ok" {
			t.Errorf("check %s is not a row", name)
		}
	}
	for _, name := range []string{"not-a-check", "__proto__", "constructor", "toString"} {
		if CheckName(name) != "unknown-check" {
			t.Errorf("%s: %s", name, CheckName(name))
		}
	}
	checks := func(names ...string) []string { return names }
	if ClaimRefusal("nonce", []string{"nonce"}, checks("totals")) != "structural-claim" {
		t.Error("structural claim")
	}
	if ClaimRefusal("amount", nil, checks("totals")) != "claim-not-requested" {
		t.Error("claim not requested")
	}
	if ClaimRefusal("payer", []string{"payer"}, checks("totals")) != "claim-outside-check" {
		t.Error("payer outside totals")
	}
	if ClaimRefusal("payer", []string{"payer"}, checks("receipt-payload")) != "" {
		t.Error("payer is read by receipt-payload")
	}
	if ClaimRefusal("amount", []string{"amount"}, checks("totals")) != "" {
		t.Error("amount is read by totals")
	}
	if ClaimRefusal("amount", []string{"amount"}, checks("step-8-completeness")) != "claim-outside-check" {
		t.Error("step-8-completeness does not read amount")
	}
	if ClaimRefusal("x402PaymentRef", []string{"x402PaymentRef"}, checks("step-8-completeness")) != "" {
		t.Error("step-8-completeness reads x402PaymentRef")
	}
	if ClaimRefusal("amount", []string{"amount"}, checks("chain")) != "claim-outside-check" {
		t.Error("chain reads no business claim")
	}
	for _, row := range []string{"step-8-match", "repeated-ref", "boundary"} {
		if ClaimRefusal("currency", []string{"currency"}, checks(row)) != "" {
			t.Errorf("%s does not read currency", row)
		}
	}
	for _, row := range []string{"ref-sieve", "duplicate-ref", "duplicate-nonce"} {
		if ClaimRefusal("x402PaymentRef", []string{"x402PaymentRef"}, checks(row)) != "" {
			t.Errorf("%s does not read x402PaymentRef", row)
		}
	}
	for _, row := range []string{"manifest-terms", "beneficiary", "countersign"} {
		if ClaimRefusal("payee", []string{"payee"}, checks(row)) != "" {
			t.Errorf("%s does not read payee", row)
		}
	}
}

func acceptedDisclosure(t *testing.T) map[string]any {
	t.Helper()
	return cloneValue(t, caseByID(t, "disclosure-accepted")).(map[string]any)
}

func replaceOnce(t *testing.T, hay, old, neu []byte) []byte {
	t.Helper()
	if len(old) != len(neu) || bytes.Equal(old, neu) {
		t.Fatal("replacement length")
	}
	found := bytes.Index(hay, old)
	if found < 0 || bytes.Index(hay[found+1:], old) >= 0 {
		t.Fatalf("pattern count")
	}
	out := append([]byte(nil), hay...)
	copy(out[found:], neu)
	return out
}

func TestDisputeBothSignatures(t *testing.T) {
	classic := acceptedDisclosure(t)
	disclosure := classic["disclosure"].(map[string]any)
	receipt := disclosure["receipt"].(map[string]any)
	original, err := hex.DecodeString(receipt["coseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte(nil), original...)
	flipped[len(flipped)-1] ^= 1
	old := sha512.Sum384(original)
	neu := sha512.Sum384(flipped)
	pq, err := hex.DecodeString(disclosure["pqCoseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	pq = replaceOnce(t, pq, old[:], neu[:])
	receipt["coseHex"] = hex.EncodeToString(flipped)
	disclosure["pqCoseHex"] = hex.EncodeToString(pq)
	r := VerifyDisclosure(disclosure, classic["opening"], classic["policy"], classic["pins"], classic["heldReceiptHashes"])
	if r.OK || r.Code != "classic-signature-bad" {
		t.Fatalf("classic signature: ok %v code %s", r.OK, r.Code)
	}

	post := acceptedDisclosure(t)
	disclosure = post["disclosure"].(map[string]any)
	pq, err = hex.DecodeString(disclosure["pqCoseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	pq[len(pq)-1] ^= 1
	disclosure["pqCoseHex"] = hex.EncodeToString(pq)
	r = VerifyDisclosure(disclosure, post["opening"], post["policy"], post["pins"], post["heldReceiptHashes"])
	if r.OK || r.Code != "pq-signature-bad" {
		t.Fatalf("pq signature: ok %v code %s", r.OK, r.Code)
	}
}

func TestDisputeSamePayload(t *testing.T) {
	caseFile := acceptedDisclosure(t)
	disclosure := caseFile["disclosure"].(map[string]any)
	raw, err := hex.DecodeString(disclosure["pqCoseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	payload := decoded.([]any)[2].([]byte)
	changed := append([]byte(nil), payload...)
	changed[0] ^= 1
	disclosure["pqCoseHex"] = hex.EncodeToString(replaceOnce(t, raw, payload, changed))
	r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
	if r.OK || r.Code != "pq-suite-mismatch" {
		t.Fatalf("payload: ok %v code %s", r.OK, r.Code)
	}
}

func TestDisputeContentType(t *testing.T) {
	caseFile := acceptedDisclosure(t)
	disclosure := caseFile["disclosure"].(map[string]any)
	raw, err := hex.DecodeString(disclosure["pqCoseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	from := []byte("application/cedulon-disclosure-record")
	to := []byte("application/cedulon-disclosure-recorX")
	disclosure["pqCoseHex"] = hex.EncodeToString(replaceOnce(t, raw, from, to))
	r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
	if r.OK || r.Code != "pq-suite-mismatch" {
		t.Fatalf("content type: ok %v code %s", r.OK, r.Code)
	}
}

func TestDisputeClassicContentType(t *testing.T) {
	caseFile := acceptedDisclosure(t)
	disclosure := caseFile["disclosure"].(map[string]any)
	receipt := disclosure["receipt"].(map[string]any)
	raw, err := hex.DecodeString(receipt["coseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	from := []byte("application/cedulon-disclosure-record")
	to := []byte("application/cedulon-disclosure-recorX")
	receipt["coseHex"] = hex.EncodeToString(replaceOnce(t, raw, from, to))
	r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
	if r.OK || r.Code != "pq-suite-mismatch" {
		t.Fatalf("classic content type: ok %v code %s", r.OK, r.Code)
	}
}

func TestDisputeClaimsAndClassicContentType(t *testing.T) {
	caseFile := acceptedDisclosure(t)
	disclosure := caseFile["disclosure"].(map[string]any)
	receipt := disclosure["receipt"].(map[string]any)
	raw, err := hex.DecodeString(receipt["coseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	from := []byte("application/cedulon-disclosure-record")
	to := []byte("application/cedulon-disclosure-recorX")
	receipt["coseHex"] = hex.EncodeToString(replaceOnce(t, raw, from, to))
	claims := receipt["claims"].(map[string]any)
	id, ok := claims["disputeId"].(string)
	if !ok || id == "" {
		t.Fatal("disputeId")
	}
	claims["disputeId"] = id + "x"
	r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
	if r.OK || r.Code != "pq-suite-mismatch" {
		t.Fatalf("claims and classic content type: ok %v code %s", r.OK, r.Code)
	}
}

func TestDisputeClaimAndPqExtraDigit(t *testing.T) {
	caseFile := acceptedDisclosure(t)
	disclosure := caseFile["disclosure"].(map[string]any)
	receipt := disclosure["receipt"].(map[string]any)
	claims := receipt["claims"].(map[string]any)
	id, ok := claims["disputeId"].(string)
	if !ok || id == "" {
		t.Fatal("disputeId")
	}
	claims["disputeId"] = id + "x"
	pq, ok := disclosure["pqCoseHex"].(string)
	if !ok || pq == "" {
		t.Fatal("pqCoseHex")
	}
	disclosure["pqCoseHex"] = pq + "0"
	r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
	if r.OK || r.Code != "pq-signature-bad" {
		t.Fatalf("claim and pq extra digit: ok %v code %s", r.OK, r.Code)
	}
}

func TestDisputeExtraMember(t *testing.T) {
	caseFile := cloneValue(t, caseByID(t, "dispute-accepted")).(map[string]any)
	disclosure := caseFile["disclosure"].(map[string]any)
	disclosure["displayName"] = "shown"
	r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
	if r.OK || r.Code != "pq-suite-mismatch" {
		t.Fatalf("extra member: ok %v code %s", r.OK, r.Code)
	}
	report := callDispute(caseFile, caseFile["opening"], disclosure, caseFile["policy"], true)
	if report.OK || report.Refused != "pq-suite-mismatch" || report.Guarantee != "conditional" {
		t.Fatalf("extra member report: ok %v guarantee %s refused %s", report.OK, report.Guarantee, report.Refused)
	}
	if len(report.Findings) != 0 || len(report.Warnings) != 0 {
		t.Fatalf("extra member findings %v warnings %v", report.Findings, report.Warnings)
	}
}

func TestDisputeWrapperShapeBeforeExtraMember(t *testing.T) {
	rows := []struct {
		name  string
		edit  func(record map[string]any)
		extra bool
		code  string
	}{
		{"hybrid 2 and an extra member", func(r map[string]any) { r["hybrid"] = json.Number("2") }, true, "dispute-shape"},
		{"pqCoseHex a number and an extra member", func(r map[string]any) { r["pqCoseHex"] = json.Number("7") }, true, "dispute-shape"},
		{"receipt without signature and an extra member", func(r map[string]any) { delete(r["receipt"].(map[string]any), "signature") }, true, "dispute-shape"},
		{"empty pqCoseHex", func(r map[string]any) { r["pqCoseHex"] = "" }, false, "pq-signature-missing"},
		{"empty pqCoseHex and an extra member", func(r map[string]any) { r["pqCoseHex"] = "" }, true, "pq-suite-mismatch"},
		{"claims an array and an extra member", func(r map[string]any) { r["receipt"].(map[string]any)["claims"] = []any{} }, true, "pq-suite-mismatch"},
		{"claims an array", func(r map[string]any) { r["receipt"].(map[string]any)["claims"] = []any{} }, false, "pq-suite-mismatch"},
		{"a required member missing and an extra member", func(r map[string]any) { delete(r, "pqCoseHex") }, true, "dispute-shape"},
	}
	for _, row := range rows {
		caseFile := cloneValue(t, caseByID(t, "disclosure-accepted")).(map[string]any)
		disclosure := caseFile["disclosure"].(map[string]any)
		row.edit(disclosure)
		if row.extra {
			disclosure["displayName"] = "shown"
		}
		r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
		if r.OK || r.Code != row.code {
			t.Errorf("%s: ok %v code %s, want %s", row.name, r.OK, r.Code, row.code)
		}
	}
}

func TestDisputeCedulonPair(t *testing.T) {
	caseFile := acceptedDisclosure(t)
	disclosure := caseFile["disclosure"].(map[string]any)
	receipt := disclosure["receipt"].(map[string]any)
	classic, err := hex.DecodeString(receipt["coseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384(classic)
	raw, err := hex.DecodeString(disclosure["pqCoseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	found := bytes.Index(raw, digest[:])
	if found < 0 || bytes.Index(raw[found+1:], digest[:]) >= 0 {
		t.Fatal("pair digest count")
	}
	raw[found] ^= 1
	disclosure["pqCoseHex"] = hex.EncodeToString(raw)
	r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
	if r.OK || r.Code != "pq-suite-mismatch" {
		t.Fatalf("cedulon-pair: ok %v code %s", r.OK, r.Code)
	}
}

func TestDisputeConfiguredPair(t *testing.T) {
	caseFile := acceptedDisclosure(t)
	other := caseByID(t, "unpinned-signer")["opening"].(map[string]any)["publicKeyPem"]
	policy := cloneValue(t, caseFile["policy"]).(map[string]any)
	pairs := policy["receiptPairs"].([]any)
	pair := cloneValue(t, pairs[0]).(map[string]any)
	pair["ed25519Spki"] = other
	policy["receiptPairs"] = []any{pair}
	r := VerifyDisclosure(caseFile["disclosure"], caseFile["opening"], policy, caseFile["pins"], caseFile["heldReceiptHashes"])
	if r.OK || r.Code != "issuer-key-mismatch" {
		t.Fatalf("configured pair: ok %v code %s", r.OK, r.Code)
	}
}

func TestDisputeMissingPqMember(t *testing.T) {
	caseFile := acceptedDisclosure(t)
	disclosure := caseFile["disclosure"].(map[string]any)
	delete(disclosure, "pqCoseHex")
	r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
	if r.OK || r.Code != "dispute-shape" {
		t.Fatalf("missing pq: ok %v code %s", r.OK, r.Code)
	}
}

func TestDisputeRecordHashBinding(t *testing.T) {
	bad := caseByID(t, "opening-unverified")
	opening := VerifyOpening(bad["opening"], bad["pins"], bad["heldReceiptHashes"])
	if !opening.OK {
		t.Fatalf("opening itself: %s", opening.Code)
	}
	cose, err := hex.DecodeString(bad["opening"].(map[string]any)["coseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cose)
	got := hex.EncodeToString(sum[:])
	claims := bad["disclosure"].(map[string]any)["receipt"].(map[string]any)["claims"].(map[string]any)
	if claims["openingHash"] == got {
		t.Fatal("opening-unverified hash matches the opening bytes")
	}
	disclosed := VerifyDisclosure(bad["disclosure"], bad["opening"], bad["policy"], bad["pins"], bad["heldReceiptHashes"])
	if disclosed.OK || disclosed.Code != "opening-unverified" {
		t.Fatalf("opening hash: ok %v code %s", disclosed.OK, disclosed.Code)
	}

	good := caseByID(t, "dispute-accepted")
	receipt := good["disclosure"].(map[string]any)["receipt"].(map[string]any)
	classic, err := hex.DecodeString(receipt["coseHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	bound := sha256.Sum256(classic)
	retention := good["retention"].(map[string]any)["claims"].(map[string]any)
	if retention["disclosureHash"] != hex.EncodeToString(bound[:]) {
		t.Fatal("accepted retention is not bound to the classic disclosure bytes")
	}
	hashed := caseByID(t, "retention-record-hash")
	record := VerifyDisclosure(hashed["disclosure"], hashed["opening"], hashed["policy"], hashed["pins"], hashed["heldReceiptHashes"])
	if !record.OK {
		t.Fatalf("disclosure of the hash case: %s", record.Code)
	}
	report := callDispute(hashed, hashed["opening"], hashed["disclosure"], hashed["policy"], true)
	if report.OK || report.Refused != "retention-record-hash" || report.Guarantee != "conditional" {
		t.Fatalf("retention hash: ok %v guarantee %s refused %s", report.OK, report.Guarantee, report.Refused)
	}
	if len(report.Findings) != 0 || len(report.Warnings) != 0 {
		t.Fatalf("retention hash findings %v warnings %v", report.Findings, report.Warnings)
	}
}

func TestDisputeNullRetention(t *testing.T) {
	c := caseByID(t, "dispute-accepted")
	report := VerifyDispute(c["opening"], c["disclosure"], c["pins"], c["heldReceiptHashes"], c["policy"], nil, true)
	if report.OK || report.Refused != "dispute-shape" || report.Guarantee != "conditional" {
		t.Fatalf("null retention: ok %v guarantee %s refused %s", report.OK, report.Guarantee, report.Refused)
	}
}

func TestDisputeUnreadClaimsBeforeLaterRetention(t *testing.T) {
	c := caseByID(t, "recipient-claims-exceed-check")
	report := callDispute(c, c["opening"], c["disclosure"], c["policy"], true)
	if report.OK || report.Guarantee != "unconditional" || report.Refused != "" {
		t.Fatalf("exceed: ok %v guarantee %s refused %s", report.OK, report.Guarantee, report.Refused)
	}
	if !sameMultiset(report.Findings, []string{"recipient-claims-exceed-check", "recipient-claims-exceed-check"}) || len(report.Warnings) != 0 {
		t.Fatalf("exceed findings %v warnings %v", report.Findings, report.Warnings)
	}
}

func TestDisputeEmptyProtectedHeader(t *testing.T) {
	openingCase := cloneValue(t, caseByID(t, "dispute-accepted")).(map[string]any)
	opening := openingCase["opening"].(map[string]any)
	opening["coseHex"] = "8441a0a04040"
	opened := VerifyOpening(opening, openingCase["pins"], openingCase["heldReceiptHashes"])
	if opened.OK || opened.Code != "cose-protected-header" {
		t.Fatalf("opening: ok %v code %s", opened.OK, opened.Code)
	}
	chain := cloneValue(t, caseByID(t, "dispute-accepted")).(map[string]any)
	retention := chain["retention"].(map[string]any)
	retention["coseHex"] = "8441a0a04040"
	report := callDispute(chain, chain["opening"], chain["disclosure"], chain["policy"], true)
	if report.OK || report.Refused != "cose-protected-header" || report.Guarantee != "conditional" {
		t.Fatalf("retention: ok %v guarantee %s refused %s", report.OK, report.Guarantee, report.Refused)
	}
	if len(report.Findings) != 0 || len(report.Warnings) != 0 {
		t.Fatalf("retention findings %v warnings %v", report.Findings, report.Warnings)
	}
}

func padHex(t *testing.T, text string, n int) string {
	t.Helper()
	if len(text) > n {
		t.Fatalf("hex %d past %d", len(text), n)
	}
	return text + strings.Repeat("0", n-len(text))
}

func TestDisputeDisclosureHexLengthBounds(t *testing.T) {
	const bound = 131072
	check := func(label string, disclosure map[string]any, caseFile map[string]any, want string) {
		t.Helper()
		r := VerifyDisclosure(disclosure, caseFile["opening"], caseFile["policy"], caseFile["pins"], caseFile["heldReceiptHashes"])
		if r.OK || r.Code != want {
			t.Fatalf("%s: ok %v code %s", label, r.OK, r.Code)
		}
	}
	atClassic := acceptedDisclosure(t)
	receipt := atClassic["disclosure"].(map[string]any)["receipt"].(map[string]any)
	receipt["coseHex"] = padHex(t, receipt["coseHex"].(string), bound)
	check("classic at bound", atClassic["disclosure"].(map[string]any), atClassic, "pq-suite-mismatch")

	overClassic := acceptedDisclosure(t)
	receipt = overClassic["disclosure"].(map[string]any)["receipt"].(map[string]any)
	receipt["coseHex"] = padHex(t, receipt["coseHex"].(string), bound+1)
	check("classic over bound", overClassic["disclosure"].(map[string]any), overClassic, "pq-suite-mismatch")

	atPQ := acceptedDisclosure(t)
	disclosure := atPQ["disclosure"].(map[string]any)
	disclosure["receipt"].(map[string]any)["coseHex"] = ""
	disclosure["pqCoseHex"] = padHex(t, disclosure["pqCoseHex"].(string), bound)
	check("pq at bound", disclosure, atPQ, "pq-suite-mismatch")

	overPQ := acceptedDisclosure(t)
	disclosure = overPQ["disclosure"].(map[string]any)
	disclosure["receipt"].(map[string]any)["coseHex"] = ""
	disclosure["pqCoseHex"] = padHex(t, disclosure["pqCoseHex"].(string), bound+1)
	check("pq over bound", disclosure, overPQ, "pq-signature-bad")
}

func namedDecoder(t *testing.T, coseHex, want string) {
	t.Helper()
	openingCase := cloneValue(t, caseByID(t, "dispute-accepted")).(map[string]any)
	openingCase["opening"].(map[string]any)["coseHex"] = coseHex
	opened := VerifyOpening(openingCase["opening"], openingCase["pins"], openingCase["heldReceiptHashes"])
	if opened.OK || opened.Code != want {
		t.Fatalf("opening: ok %v code %s", opened.OK, opened.Code)
	}
	chain := cloneValue(t, caseByID(t, "dispute-accepted")).(map[string]any)
	chain["retention"].(map[string]any)["coseHex"] = coseHex
	report := callDispute(chain, chain["opening"], chain["disclosure"], chain["policy"], true)
	if report.OK || report.Refused != want || report.Guarantee != "conditional" || len(report.Findings) != 0 || len(report.Warnings) != 0 {
		t.Fatalf("retention: ok %v guarantee %s refused %s findings %v warnings %v", report.OK, report.Guarantee, report.Refused, report.Findings, report.Warnings)
	}
}

func TestDisputeCborEof(t *testing.T) {
	namedDecoder(t, "8440a04040", "cbor-eof")
}

func TestDisputeCoseSign1Types(t *testing.T) {
	namedDecoder(t, "84a0a0f6f6", "cose-sign1-types")
}

func TestDisputePqUtf16Length(t *testing.T) {
	check := func(suffix, want string) {
		t.Helper()
		file := acceptedDisclosure(t)
		disclosure := file["disclosure"].(map[string]any)
		disclosure["receipt"].(map[string]any)["coseHex"] = ""
		disclosure["pqCoseHex"] = strings.Repeat("0", 131071) + suffix
		r := VerifyDisclosure(disclosure, file["opening"], file["policy"], file["pins"], file["heldReceiptHashes"])
		if r.OK || r.Code != want {
			t.Fatalf("%q: ok %v code %s", suffix, r.OK, r.Code)
		}
	}
	check("\u00e9", "pq-suite-mismatch")
	check("\U0001F600", "pq-signature-bad")
}

func TestDisputeOpeningAndRetentionUtf16Length(t *testing.T) {
	check := func(coseHex, want string) {
		t.Helper()
		openingCase := cloneValue(t, caseByID(t, "dispute-accepted")).(map[string]any)
		openingCase["opening"].(map[string]any)["coseHex"] = coseHex
		opened := VerifyOpening(openingCase["opening"], openingCase["pins"], openingCase["heldReceiptHashes"])
		if opened.OK || opened.Code != want {
			t.Fatalf("opening: ok %v code %s", opened.OK, opened.Code)
		}
		chain := cloneValue(t, caseByID(t, "dispute-accepted")).(map[string]any)
		chain["retention"].(map[string]any)["coseHex"] = coseHex
		report := callDispute(chain, chain["opening"], chain["disclosure"], chain["policy"], true)
		if report.OK || report.Refused != want || report.Guarantee != "conditional" || len(report.Findings) != 0 || len(report.Warnings) != 0 {
			t.Fatalf("retention: ok %v guarantee %s refused %s", report.OK, report.Guarantee, report.Refused)
		}
	}
	check("\U0001F600", "hex-not-hex")
	check(strings.Repeat("0", 131071)+"\U0001F600", "cbor-too-large")
}
