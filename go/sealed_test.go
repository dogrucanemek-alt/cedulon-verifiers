package cedulon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
)

func loadSealedNamed(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "vectors", name))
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

func loadSealedFile(t *testing.T) map[string]any {
	t.Helper()
	return loadSealedNamed(t, "sealed-v1.json")
}

func sealedHex(t *testing.T, v any) []byte {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("hex value is %T", v)
	}
	out, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sealedInt(t *testing.T, v any) int {
	t.Helper()
	n, ok := v.(json.Number)
	if !ok {
		t.Fatalf("number is %T", v)
	}
	i, err := n.Int64()
	if err != nil {
		t.Fatal(err)
	}
	return int(i)
}

func sealedPins(file map[string]any) map[string]any {
	issuer := file["keys"].(map[string]any)["issuer"].(map[string]any)
	return map[string]any{
		"issuerRootPem": []any{issuer["ed25519Spki"]},
		"payeeRootPem":  []any{},
		"arbiterPem":    []any{},
	}
}

func TestDisclosureResultCarriesThePair(t *testing.T) {
	file := loadSealedFile(t)
	pins := sealedPins(file)
	got, code := verifyDisclosure(file["disclosure"], file["opening"], file["policy"], pins, file["heldReceiptHashes"])
	if code != "" {
		t.Fatalf("disclosure: %s", code)
	}
	issuer := file["keys"].(map[string]any)["issuer"].(map[string]any)
	ed, err := publicValueDER(issuer["ed25519Spki"].(string))
	if err != nil {
		t.Fatal(err)
	}
	pq, err := publicValueDER(issuer["mlDsa87Spki"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.pair.ed, ed) || !bytes.Equal(got.pair.pq, pq) {
		t.Fatal("the disclosure result does not carry the pair that verified it")
	}
	if got.body.recipient == "" || got.digest == "" || len(got.body.hashes) != 2 {
		t.Fatalf("recipient %q record hash %q receipts %d", got.body.recipient, got.digest, len(got.body.hashes))
	}
}

func TestAppendixA6(t *testing.T) {
	file := loadSealedFile(t)
	kat := file["kat"].(map[string]any)
	setup := kat["setup"].(map[string]any)
	info := sealedHex(t, setup["info"])
	sk, err := hpke.MLKEM1024P384().DeriveKeyPair(sealedHex(t, setup["ikmR"]))
	if err != nil {
		t.Fatal(err)
	}
	skBytes, err := sk.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(skBytes, sealedHex(t, setup["skRm"])) {
		t.Fatal("DeriveKeyPair private key is not skRm")
	}
	if !bytes.Equal(sk.PublicKey().Bytes(), sealedHex(t, setup["pkRm"])) {
		t.Fatal("DeriveKeyPair public key is not pkRm")
	}
	enc := sealedHex(t, setup["enc"])
	recipient, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal(err)
	}
	encryptions := kat["encryptions"].([]any)
	if len(encryptions) != 10 {
		t.Fatalf("encryptions: %d", len(encryptions))
	}
	for i, item := range encryptions {
		one := item.(map[string]any)
		if sealedInt(t, one["sequence number"]) != i {
			t.Fatalf("encryption %d is out of sequence", i)
		}
		aad := sealedHex(t, one["aad"])
		pt, err := recipient.Open(aad, sealedHex(t, one["ct"]))
		if err != nil {
			t.Fatalf("encryption %d: %v", i, err)
		}
		if !bytes.Equal(pt, sealedHex(t, one["pt"])) {
			t.Fatalf("encryption %d plaintext differs", i)
		}
	}
	first := encryptions[0].(map[string]any)
	alone, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := alone.Open(sealedHex(t, first["aad"]), sealedHex(t, first["ct"]))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, sealedHex(t, first["pt"])) {
		t.Fatal("entry zero did not open on its own")
	}
	second := encryptions[1].(map[string]any)
	fresh, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Open(sealedHex(t, second["aad"]), sealedHex(t, second["ct"])); err == nil {
		t.Fatal("entry one opened apart from the sequence")
	}
	exports := kat["exports"].([]any)
	if len(exports) != 5 {
		t.Fatalf("exports: %d", len(exports))
	}
	for i, item := range exports {
		one := item.(map[string]any)
		got, err := recipient.Export(string(sealedHex(t, one["exporter_context"])), sealedInt(t, one["L"]))
		if err != nil {
			t.Fatalf("export %d: %v", i, err)
		}
		if !bytes.Equal(got, sealedHex(t, one["exported_value"])) {
			t.Fatalf("export %d differs", i)
		}
	}
	t.Logf("%s Recipient.Export", runtime.Version())
}

func TestSealedDisclosure(t *testing.T) {
	file := loadSealedFile(t)
	recipient := file["recipient"].(map[string]any)
	sum := sha256.Sum256([]byte(recipient["seedLabel"].(string)))
	if !bytes.Equal(sum[:], sealedHex(t, recipient["ikm"])) {
		t.Fatal("ikm is not the SHA-256 of the seed label")
	}
	sk, err := hpke.MLKEM1024P384().DeriveKeyPair(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	skBytes, err := sk.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(skBytes, sealedHex(t, recipient["privateKey"])) {
		t.Fatal("DeriveKeyPair private key is not the recipient private key")
	}
	if !bytes.Equal(sk.PublicKey().Bytes(), sealedHex(t, recipient["publicKey"])) {
		t.Fatal("DeriveKeyPair public key is not the recipient public key")
	}
	pins := sealedPins(file)
	statement := sealedHex(t, recipient["kemStatementHash"])
	cases := file["cases"].([]any)
	if len(cases) != 8 {
		t.Fatalf("cases: %d", len(cases))
	}
	for _, item := range cases {
		one := item.(map[string]any)
		id := one["id"].(string)
		sealed := one["sealed"].([]any)
		expected := one["expected"].(map[string]any)
		got := OpenSealedDisclosure(
			file["opening"], file["disclosure"], file["policy"], pins, file["heldReceiptHashes"],
			statement, skBytes, sealed,
		)
		verdict, _ := expected["verdict"].(string)
		wantCode, _ := expected["code"].(string)
		if verdict == "opened" {
			if !got.OK || got.Code != "" {
				t.Fatalf("%s: ok %v code %s", id, got.OK, got.Code)
			}
			if len(sealed) != 2 || len(got.ReceiptHashes) != 2 || len(got.Plaintexts) != 2 {
				t.Fatalf("%s: sealed %d receipts %d plaintexts %d", id, len(sealed), len(got.ReceiptHashes), len(got.Plaintexts))
			}
			plaintexts := expected["plaintexts"].([]any)
			receipts := expected["receipts"].([]any)
			for i := range got.Plaintexts {
				if got.ReceiptHashes[i] != receipts[i].(map[string]any)["receiptHash"] {
					t.Fatalf("%s: plaintext %d is not receipt %d", id, i, i)
				}
				if hex.EncodeToString(got.Plaintexts[i]) != plaintexts[i] {
					t.Fatalf("%s: plaintext %d differs", id, i)
				}
			}
			continue
		}
		if got.OK || got.Code != wantCode {
			t.Fatalf("%s: ok %v code %s, want %s", id, got.OK, got.Code, wantCode)
		}
	}
}

func sealedFileKey(t *testing.T, file map[string]any) []byte {
	t.Helper()
	return sealedHex(t, file["recipient"].(map[string]any)["privateKey"])
}

func openSealedCase(t *testing.T, file map[string]any, sealed []any) SealedResult {
	t.Helper()
	statement := sealedHex(t, file["recipient"].(map[string]any)["kemStatementHash"])
	return OpenSealedDisclosure(
		file["opening"], file["disclosure"], file["policy"], sealedPins(file), file["heldReceiptHashes"],
		statement, sealedFileKey(t, file), sealed,
	)
}

// sign1Octets writes a COSE_Sign1 with an empty unprotected header.
func sign1Octets(protected, payload, signature []byte) []byte {
	out := append([]byte{0x84}, Encode(protected)...)
	out = append(out, 0xa0)
	out = append(out, Encode(payload)...)
	return append(out, Encode(signature)...)
}

// resealed seals plaintext under the protected header of object, then signs the
// envelope with the issuer's pair from the seeds the file names: RFC 8032
// section 7.1 test 1 for Ed25519, 0x01 repeated for ML-DSA-87.
func resealed(t *testing.T, file, object map[string]any, plaintext []byte) map[string]any {
	t.Helper()
	return resealedUnder(t, file, object, plaintext, sealedHex(t, file["record"].(map[string]any)["disclosureRecordHash"]))
}

func resealedUnder(t *testing.T, file, object map[string]any, plaintext, recordHash []byte) map[string]any {
	t.Helper()
	edSeed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	edKey := ed25519.NewKeyFromSeed(edSeed)
	pqKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	issuer := file["keys"].(map[string]any)["issuer"].(map[string]any)
	edDER, err := publicValueDER(issuer["ed25519Spki"].(string))
	if err != nil {
		t.Fatal(err)
	}
	pqDER, err := publicValueDER(issuer["mlDsa87Spki"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(edDER, edKey.Public().(ed25519.PublicKey)) || !bytes.HasSuffix(pqDER, pqKey.PublicKey().Bytes()) {
		t.Fatal("the seeds do not give the issuer's pair")
	}

	classicOctets := sealedHex(t, object["receipt"].(map[string]any)["coseHex"])
	classic, err := ParseSign1(classicOctets)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sign1Octets(classic.Protected, classic.Payload, classic.Signature), classicOctets) {
		t.Fatal("the classic half is not a COSE_Sign1 with an empty unprotected header")
	}
	pqOctets := sealedHex(t, object["pqCoseHex"])
	pq, err := ParseSign1(pqOctets)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sign1Octets(pq.Protected, pq.Payload, pq.Signature), pqOctets) {
		t.Fatal("the ML-DSA-87 half is not a COSE_Sign1 with an empty unprotected header")
	}
	parsed, code := parseEncrypt0(classic.Payload)
	if code != "" {
		t.Fatal(code)
	}

	pk, err := hpke.MLKEM1024P384().NewPublicKey(sealedHex(t, file["recipient"].(map[string]any)["publicKey"]))
	if err != nil {
		t.Fatal(err)
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA384(), hpke.AES256GCM(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := sender.Seal(Encode([]any{"Encrypt0", parsed.protected, recordHash}), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	encrypt0 := append([]byte{0x83}, Encode(parsed.protected)...)
	encrypt0 = append(encrypt0, 0xa1)
	encrypt0 = append(encrypt0, Encode(labelEK)...)
	encrypt0 = append(encrypt0, Encode(enc)...)
	encrypt0 = append(encrypt0, Encode(ciphertext)...)

	newClassic := sign1Octets(classic.Protected, encrypt0, ed25519.Sign(edKey, sigStructure(classic.Protected, encrypt0)))
	// The ML-DSA-87 half binds the classic half by its SHA-384.
	oldDigest := sha512.Sum384(classicOctets)
	newDigest := sha512.Sum384(newClassic)
	if bytes.Count(pq.Protected, oldDigest[:]) != 1 {
		t.Fatal("the ML-DSA-87 header does not name the classic half once")
	}
	pqProtected := bytes.Replace(pq.Protected, oldDigest[:], newDigest[:], 1)
	pqSig, err := pqKey.SignDeterministic(sigStructure(pqProtected, encrypt0), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	for k, v := range object {
		out[k] = v
	}
	out["receipt"] = map[string]any{"coseHex": hex.EncodeToString(newClassic)}
	out["pqCoseHex"] = hex.EncodeToString(sign1Octets(pqProtected, encrypt0, pqSig))
	return out
}

// An object whose protected receiptHash names the record's first receipt but
// whose presentation is the second receipt is refused after it opens.
func TestSealedPresentationMustBeTheNamedReceipt(t *testing.T) {
	file := loadSealedFile(t)
	positive := file["cases"].([]any)[0].(map[string]any)
	sealed := positive["sealed"].([]any)
	plaintexts := positive["expected"].(map[string]any)["plaintexts"].([]any)
	first := sealed[0].(map[string]any)

	same := resealed(t, file, first, sealedHex(t, plaintexts[0]))
	if got := openSealedCase(t, file, []any{same, sealed[1]}); !got.OK || got.Code != "" {
		t.Fatalf("a fresh seal of the first plaintext: ok %v code %s", got.OK, got.Code)
	}

	moved := resealed(t, file, first, sealedHex(t, plaintexts[1]))
	got := openSealedCase(t, file, []any{moved, sealed[1]})
	if got.OK || got.Code != "disclosure-receipt-set" || got.Plaintexts != nil {
		t.Fatalf("the second receipt sealed for the first: ok %v code %q plaintexts %d", got.OK, got.Code, len(got.Plaintexts))
	}
}

// Objects may come in any order; each is matched to the receipt its protected
// receiptHash names, and the result follows the record's order.
func TestSealedObjectOrder(t *testing.T) {
	file := loadSealedFile(t)
	positive := file["cases"].([]any)[0].(map[string]any)
	sealed := positive["sealed"].([]any)
	expected := positive["expected"].(map[string]any)
	record := file["record"].(map[string]any)["receiptHashes"].([]any)

	got := openSealedCase(t, file, []any{sealed[1], sealed[0]})
	if !got.OK || got.Code != "" || len(got.ReceiptHashes) != 2 || len(got.Plaintexts) != 2 {
		t.Fatalf("reverse order: ok %v code %s receipts %d plaintexts %d", got.OK, got.Code, len(got.ReceiptHashes), len(got.Plaintexts))
	}
	for i := range record {
		if got.ReceiptHashes[i] != record[i] {
			t.Fatalf("reverse order: receipt %d is %s, not the record's %s", i, got.ReceiptHashes[i], record[i])
		}
		if hex.EncodeToString(got.Plaintexts[i]) != expected["plaintexts"].([]any)[i] {
			t.Fatalf("reverse order: plaintext %d is not the record's receipt %d", i, i)
		}
	}

	for name, objects := range map[string][]any{
		"one object twice":    {sealed[0], sealed[0]},
		"one receipt missing": {sealed[1]},
		"one object too many": {sealed[0], sealed[1], sealed[1]},
		"no object":           {},
	} {
		got := openSealedCase(t, file, objects)
		if got.OK || got.Code != "disclosure-receipt-set" {
			t.Fatalf("%s: ok %v code %q", name, got.OK, got.Code)
		}
	}
}

// An outer envelope with a member other than hybrid, receipt and pqCoseHex is
// refused as an envelope fault.
func TestSealedEnvelopeExtraMember(t *testing.T) {
	file := loadSealedFile(t)
	sealed := file["cases"].([]any)[0].(map[string]any)["sealed"].([]any)
	for _, name := range []string{"extra", "coseHex", "checkpoint"} {
		object := map[string]any{name: "unknown"}
		for k, v := range sealed[0].(map[string]any) {
			object[k] = v
		}
		got := openSealedCase(t, file, []any{object, sealed[1]})
		if got.OK || got.Code != "disclosure-envelope-unsigned" || got.Plaintexts != nil {
			t.Fatalf("member %s: ok %v code %q plaintexts %d", name, got.OK, got.Code, len(got.Plaintexts))
		}
	}
}

// paddedPlaintext writes {-71011: [presentation, pqHalf], -71012: pad} with
// the smallest pad that brings it to a multiple of 1024 octets.
func paddedPlaintext(presentation, pqHalf []byte) []byte {
	out := []byte{0xa2}
	out = append(out, Encode(labelPresented)...)
	out = append(out, 0x82)
	out = append(out, Encode(presentation)...)
	out = append(out, Encode(pqHalf)...)
	out = append(out, Encode(labelPad)...)
	return append(out, Encode(make([]byte, padLen(unpaddedLen(len(presentation), len(pqHalf)))))...)
}

// A presentation that is not a key binding token over an issued SD-CWT is
// missing-kbt: the issued SD-CWT alone, whose SHA-256 is the named receipt,
// and a token whose unprotected header is not a map.
func TestSealedUnreadablePresentation(t *testing.T) {
	file := loadSealedFile(t)
	positive := file["cases"].([]any)[0].(map[string]any)
	sealed := positive["sealed"].([]any)
	plaintext := sealedHex(t, positive["expected"].(map[string]any)["plaintexts"].([]any)[0])
	receipt := sealedHex(t, file["record"].(map[string]any)["receiptHashes"].([]any)[0])

	decoded, err := Decode(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	parts, _ := decoded.(Map).Get(labelPresented)
	presentation, _ := parts.([]any)[0].([]byte)
	pqHalf, _ := parts.([]any)[1].([]byte)
	if !bytes.Equal(paddedPlaintext(presentation, pqHalf), plaintext) {
		t.Fatal("paddedPlaintext does not rebuild the first plaintext")
	}
	issued, code := issuedOctets(presentation)
	if digest := sha256.Sum256(issued); code != "" || !bytes.Equal(digest[:], receipt) {
		t.Fatalf("the first presentation does not carry the first receipt: %q", code)
	}
	kbt, err := Decode(presentation)
	if err != nil {
		t.Fatal(err)
	}
	token := kbt.([]any)
	unprotectedNotAMap := append([]byte{0x84}, Encode(token[0])...)
	unprotectedNotAMap = append(unprotectedNotAMap, Encode(int64(0))...)
	unprotectedNotAMap = append(unprotectedNotAMap, Encode(token[2])...)
	unprotectedNotAMap = append(unprotectedNotAMap, Encode(token[3])...)

	for name, unreadable := range map[string][]byte{
		"the issued SD-CWT alone":      issued,
		"unprotected header not a map": unprotectedNotAMap,
	} {
		object := resealed(t, file, sealed[0].(map[string]any), paddedPlaintext(unreadable, pqHalf))
		got := openSealedCase(t, file, []any{object, sealed[1]})
		if got.OK || got.Code != "missing-kbt" || got.Plaintexts != nil {
			t.Fatalf("%s: ok %v code %q plaintexts %d", name, got.OK, got.Code, len(got.Plaintexts))
		}
	}
}

// TestSealedV2 opens each group of sealed-v2.json under that group's record.
// An opened case matches the receipt hashes and the plaintext octets.
func TestSealedV2(t *testing.T) {
	file := loadSealedNamed(t, "sealed-v2.json")
	pins := sealedPins(file)
	key := sealedHex(t, file["recipient"].(map[string]any)["privateKey"])
	groups := file["groups"].([]any)
	seen := 0
	for _, item := range groups {
		group := item.(map[string]any)
		statement := sealedHex(t, group["kemStatementHash"])
		for _, caseItem := range group["cases"].([]any) {
			one := caseItem.(map[string]any)
			id := one["id"].(string)
			seen++
			got := OpenSealedDisclosure(
				group["opening"], group["disclosure"], file["policy"], pins, group["heldReceiptHashes"],
				statement, key, one["sealed"].([]any),
			)
			expected := one["expected"].(map[string]any)
			verdict, _ := expected["verdict"].(string)
			wantCode, _ := expected["code"].(string)
			if verdict == "opened" {
				if !got.OK || got.Code != "" {
					t.Fatalf("%s: ok %v code %s", id, got.OK, got.Code)
				}
				receipts := expected["receipts"].([]any)
				plaintexts := expected["plaintexts"].([]any)
				if len(got.ReceiptHashes) != len(receipts) || len(got.Plaintexts) != len(plaintexts) {
					t.Fatalf("%s: receipts %d plaintexts %d", id, len(got.ReceiptHashes), len(got.Plaintexts))
				}
				for i := range got.Plaintexts {
					if got.ReceiptHashes[i] != receipts[i].(map[string]any)["receiptHash"] {
						t.Fatalf("%s: plaintext %d is not receipt %d", id, i, i)
					}
					if hex.EncodeToString(got.Plaintexts[i]) != plaintexts[i] {
						t.Fatalf("%s: plaintext %d differs", id, i)
					}
				}
				continue
			}
			if got.OK || got.Code != wantCode {
				t.Fatalf("%s: ok %v code %s, want %s", id, got.OK, got.Code, wantCode)
			}
		}
	}
	if seen != 6 {
		t.Fatalf("cases: %d", seen)
	}
}

func encodeCbor(v any) []byte {
	switch x := v.(type) {
	case cborSimple:
		return []byte{0xf8, byte(x)}
	case Map:
		type pair struct{ key, val []byte }
		items := make([]pair, len(x))
		for i, p := range x {
			items[i] = pair{encodeCbor(p.Key), encodeCbor(p.Value)}
		}
		sort.Slice(items, func(i, j int) bool { return bytes.Compare(items[i].key, items[j].key) < 0 })
		out := head(5, uint64(len(items)))
		for _, item := range items {
			out = append(out, item.key...)
			out = append(out, item.val...)
		}
		return out
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			out = append(out, encodeCbor(e)...)
		}
		return out
	default:
		return Encode(v)
	}
}

func openSealedGroup(t *testing.T, file, group map[string]any, sealed []any) SealedResult {
	t.Helper()
	return OpenSealedDisclosure(
		group["opening"], group["disclosure"], file["policy"], sealedPins(file), group["heldReceiptHashes"],
		sealedHex(t, group["kemStatementHash"]), sealedFileKey(t, file), sealed,
	)
}

// paddedTriple writes {-71011: [presentation, detached, holder], -71012: pad}.
func paddedTriple(presentation, detached, holder []byte) []byte {
	out := []byte{0xa2}
	out = append(out, Encode(labelPresented)...)
	out = append(out, 0x83)
	out = append(out, Encode(presentation)...)
	out = append(out, Encode(detached)...)
	out = append(out, Encode(holder)...)
	out = append(out, Encode(labelPad)...)
	n := unpaddedLens([]int{len(presentation), len(detached), len(holder)})
	return append(out, Encode(make([]byte, padLen(n)))...)
}

func detachedHalf(t *testing.T, key *mldsa.PrivateKey, protected, payload []byte) []byte {
	t.Helper()
	sig, err := key.SignDeterministic(sigStructure(protected, payload), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte{0x84}, Encode(protected)...)
	out = append(out, 0xa0, 0xf6)
	return append(out, Encode(sig)...)
}

func editedHeader(t *testing.T, protected []byte, edit func(Map) Map) []byte {
	t.Helper()
	decoded, err := Decode(protected)
	if err != nil {
		t.Fatal(err)
	}
	header, ok := decoded.(Map)
	if !ok {
		t.Fatal("protected header")
	}
	return encodeCbor(edit(append(Map(nil), header...)))
}

func setHeader(header Map, key, value any) Map {
	for i, p := range header {
		if p.Key == key {
			header[i].Value = value
			return header
		}
	}
	return append(header, Pair{Key: key, Value: value})
}

type compactFixture struct {
	file, group, object                    map[string]any
	presentation, detached, holder, issued []byte
	protected, payload                     []byte
	issuer                                 pin
	key                                    *mldsa.PrivateKey
	otherIssued                            []byte
}

func loadCompact(t *testing.T) compactFixture {
	t.Helper()
	file := loadSealedNamed(t, "sealed-v2.json")
	var fx compactFixture
	fx.file = file
	for _, item := range file["groups"].([]any) {
		group := item.(map[string]any)
		for _, caseItem := range group["cases"].([]any) {
			one := caseItem.(map[string]any)
			expected := one["expected"].(map[string]any)
			if expected["verdict"] != "opened" {
				continue
			}
			raw := sealedHex(t, expected["plaintexts"].([]any)[0])
			decoded, err := Decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			parts, _ := decoded.(Map).Get(labelPresented)
			list := parts.([]any)
			if len(list) == 3 && fx.presentation == nil {
				fx.group = group
				fx.object = one["sealed"].([]any)[0].(map[string]any)
				fx.presentation = list[0].([]byte)
				fx.detached = list[1].([]byte)
				fx.holder = list[2].([]byte)
				if !bytes.Equal(paddedTriple(fx.presentation, fx.detached, fx.holder), raw) {
					t.Fatal("paddedTriple does not rebuild the compact plaintext")
				}
			}
			if len(list) == 2 && fx.otherIssued == nil {
				issued, code := issuedOctets(list[0].([]byte))
				if code != "" {
					t.Fatal(code)
				}
				fx.otherIssued = issued
			}
		}
	}
	if fx.presentation == nil || fx.otherIssued == nil {
		t.Fatal("compact triple or the other issued receipt is missing")
	}
	disclosed, code := verifyDisclosure(fx.group["disclosure"], fx.group["opening"], file["policy"], sealedPins(file), fx.group["heldReceiptHashes"])
	if code != "" {
		t.Fatal(code)
	}
	fx.issuer = disclosed.pair
	issued, code := issuedOctets(fx.presentation)
	if code != "" {
		t.Fatal(code)
	}
	fx.issued = issued
	top, err := Decode(fx.detached)
	if err != nil {
		t.Fatal(err)
	}
	fx.protected = top.([]any)[0].([]byte)
	msg, err := ParseSign1(issued)
	if err != nil {
		t.Fatal(err)
	}
	fx.payload = msg.Payload
	pqKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(fx.issuer.pq, pqKey.PublicKey().Bytes()) {
		t.Fatal("the seed is not the ML-DSA-87 key the test pins")
	}
	fx.key = pqKey
	return fx
}

func openEditedHalf(t *testing.T, fx compactFixture, protected, payload []byte) SealedResult {
	t.Helper()
	plain := paddedTriple(fx.presentation, detachedHalf(t, fx.key, protected, payload), fx.holder)
	recordHash := sealedHex(t, fx.group["record"].(map[string]any)["disclosureRecordHash"])
	object := resealedUnder(t, fx.file, fx.object, plain, recordHash)
	return openSealedGroup(t, fx.file, fx.group, []any{object})
}

func wantRefusal(t *testing.T, got SealedResult, code string) {
	t.Helper()
	if got.OK || got.Code != code || got.Plaintexts != nil {
		t.Fatalf("ok %v code %q plaintexts %d, want %s", got.OK, got.Code, len(got.Plaintexts), code)
	}
}

// The restored issuer half is signed by the ML-DSA-87 key this test pins.
// A header or pair fault is refused with the code that verifyHybridHolder's
// issuance path returns: pq-suite-mismatch from profileProblem, and
// issuer-key-mismatch when the kid is another key's. The detail profileProblem
// names is pq-alg, content-type, protected-label, or pair-digest.
func TestRestoredIssuerHalfHeader(t *testing.T) {
	fx := loadCompact(t)
	if bytes.Equal(fx.issued, fx.otherIssued) {
		t.Fatal("the other receipt is the compact receipt")
	}

	t.Run("signed header", func(t *testing.T) {
		got := openEditedHalf(t, fx, fx.protected, fx.payload)
		if !got.OK || got.Code != "" {
			t.Fatalf("ok %v code %s", got.OK, got.Code)
		}
	})

	t.Run("wrong alg", func(t *testing.T) {
		protected := editedHeader(t, fx.protected, func(header Map) Map {
			return setHeader(header, int64(1), int64(-49))
		})
		wantRefusal(t, openEditedHalf(t, fx, protected, fx.payload), "pq-suite-mismatch")
	})

	t.Run("wrong content type", func(t *testing.T) {
		protected := editedHeader(t, fx.protected, func(header Map) Map {
			return setHeader(header, int64(3), "application/kb+cwt")
		})
		wantRefusal(t, openEditedHalf(t, fx, protected, fx.payload), "pq-suite-mismatch")
	})

	t.Run("kid of another key", func(t *testing.T) {
		other, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{2}, 32))
		if err != nil {
			t.Fatal(err)
		}
		der := append(append([]byte{}, mldsa87Prefix...), other.PublicKey().Bytes()...)
		kid := kidOf(der)
		if bytes.Equal(kid, kidOf(fx.issuer.pq)) {
			t.Fatal("the other key has the pinned kid")
		}
		protected := editedHeader(t, fx.protected, func(header Map) Map {
			return setHeader(header, int64(4), kid)
		})
		wantRefusal(t, openEditedHalf(t, fx, protected, fx.payload), "issuer-key-mismatch")
	})

	t.Run("extra protected label", func(t *testing.T) {
		protected := editedHeader(t, fx.protected, func(header Map) Map {
			return setHeader(header, int64(7), int64(1))
		})
		wantRefusal(t, openEditedHalf(t, fx, protected, fx.payload), "pq-suite-mismatch")
	})

	t.Run("bound to another issued receipt", func(t *testing.T) {
		digest := sha512.Sum384(fx.otherIssued)
		protected := editedHeader(t, fx.protected, func(header Map) Map {
			value, ok := header.Get(pairLabel)
			if !ok {
				t.Fatal("pair")
			}
			arr := append([]any(nil), value.([]any)...)
			arr[2] = digest[:]
			return setHeader(header, pairLabel, arr)
		})
		wantRefusal(t, openEditedHalf(t, fx, protected, fx.payload), "pq-suite-mismatch")
	})

	// The signature covers the changed payload and still verifies. The pair
	// label still names the original issued receipt, so the pair check
	// refuses it (detail pair-digest, code pq-suite-mismatch).
	t.Run("signature over a changed issued payload", func(t *testing.T) {
		claims, err := decodeLoose(fx.payload)
		if err != nil {
			t.Fatal(err)
		}
		rewritten, ok := claims.(Map)
		if !ok {
			t.Fatal("claims")
		}
		rewritten = append(Map(nil), rewritten...)
		found := false
		for i, p := range rewritten {
			if p.Key == int64(-70012) && p.Value == "settled" {
				rewritten[i].Value = "aborted"
				found = true
			}
		}
		if !found {
			t.Fatal("outcome")
		}
		payload := encodeCbor(rewritten)
		if bytes.Equal(payload, fx.payload) {
			t.Fatal("the issued payload did not change")
		}
		msg, err := ParseSign1(fx.issued)
		if err != nil {
			t.Fatal(err)
		}
		issued := sign1Octets(msg.Protected, payload, msg.Signature)
		detached := detachedHalf(t, fx.key, fx.protected, payload)
		if code := verifyCompactTriple(fx.presentation, detached, fx.holder, issued, fx.issuer); code != "pq-suite-mismatch" {
			t.Fatalf("code %q, want pq-suite-mismatch", code)
		}
	})
}
