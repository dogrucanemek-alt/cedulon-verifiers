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
	return resealedHeader(t, file, object, plaintext, recordHash, nil)
}

// resealedHeader is resealedUnder, with edit applied to the COSE_Encrypt0
// protected header before the plaintext is sealed. A nil edit keeps the header.
func resealedHeader(t *testing.T, file, object map[string]any, plaintext, recordHash []byte, edit func([]byte) []byte) map[string]any {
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
	protectedHeader := parsed.protected
	if edit != nil {
		protectedHeader = edit(protectedHeader)
	}

	pk, err := hpke.MLKEM1024P384().NewPublicKey(sealedHex(t, file["recipient"].(map[string]any)["publicKey"]))
	if err != nil {
		t.Fatal(err)
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA384(), hpke.AES256GCM(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := sender.Seal(Encode([]any{"Encrypt0", protectedHeader, recordHash}), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	encrypt0 := append([]byte{0x83}, Encode(protectedHeader)...)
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

// outcomeAborted rewrites claim -70012 from settled to aborted.
func outcomeAborted(t *testing.T, payload []byte) []byte {
	t.Helper()
	claims, err := decodeLoose(payload)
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
	out := encodeCbor(rewritten)
	if bytes.Equal(out, payload) {
		t.Fatal("the issued payload did not change")
	}
	return out
}

// pairBound rewrites cedulon-pair's digest to SHA-384 of the issued COSE_Sign1.
func pairBound(t *testing.T, protected, classic []byte) []byte {
	t.Helper()
	sum := sha512.Sum384(classic)
	digest := append([]byte(nil), sum[:]...)
	return editedHeader(t, protected, func(header Map) Map {
		value, ok := header.Get(pairLabel)
		if !ok {
			t.Fatal("pair")
		}
		arr := append([]any(nil), value.([]any)...)
		arr[2] = digest
		return setHeader(header, pairLabel, arr)
	})
}

// replaceIssued puts issued into the presentation's protected kcwt.
func replaceIssued(t *testing.T, presentation, issued []byte) []byte {
	t.Helper()
	msg, err := ParseSign1(issued)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := Decode(presentation)
	if err != nil {
		t.Fatal(err)
	}
	arr, ok := outer.([]any)
	if !ok || len(arr) != 4 {
		t.Fatal("presentation")
	}
	protected, ok := arr[0].([]byte)
	payload, okP := arr[2].([]byte)
	signature, okS := arr[3].([]byte)
	if !ok || !okP || !okS {
		t.Fatal("presentation")
	}
	headerBytes := editedHeader(t, protected, func(header Map) Map {
		kcwt, present := header.Get(labelKCWT)
		parts, is := kcwt.([]any)
		if !present || !is || len(parts) != 4 {
			t.Fatal("kcwt")
		}
		next := append([]any(nil), parts...)
		next[0] = append([]byte(nil), msg.Protected...)
		next[1] = Map{}
		next[2] = append([]byte(nil), msg.Payload...)
		next[3] = append([]byte(nil), msg.Signature...)
		return setHeader(header, labelKCWT, next)
	})
	out := append([]byte{0x84}, Encode(headerBytes)...)
	out = append(out, encodeCbor(arr[1])...)
	out = append(out, Encode(payload)...)
	out = append(out, Encode(signature)...)
	got, code := issuedOctets(out)
	if code != "" || !bytes.Equal(got, issued) {
		t.Fatalf("replaced presentation does not carry the issued SD-CWT: %s", code)
	}
	return out
}

type twoFixture struct {
	file, group, object map[string]any
	sealed              []any
	presentation, pq    []byte
	issued, payload     []byte
	issuer              pin
	key                 *mldsa.PrivateKey
}

func loadTwoElement(t *testing.T) twoFixture {
	t.Helper()
	file := loadSealedNamed(t, "sealed-v2.json")
	var fx twoFixture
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
			if len(list) != 2 || fx.presentation != nil {
				continue
			}
			fx.group = group
			fx.sealed = one["sealed"].([]any)
			fx.object = fx.sealed[0].(map[string]any)
			fx.presentation = list[0].([]byte)
			fx.pq = list[1].([]byte)
			if !bytes.Equal(paddedPlaintext(fx.presentation, fx.pq), raw) {
				t.Fatal("paddedPlaintext does not rebuild the two-element plaintext")
			}
		}
	}
	if fx.presentation == nil {
		t.Fatal("two-element plaintext is missing")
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
	msg, err := ParseSign1(issued)
	if err != nil {
		t.Fatal(err)
	}
	fx.payload = msg.Payload
	pqMsg, err := ParseSign1(fx.pq)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pqMsg.Payload, fx.payload) {
		t.Fatal("the PQ half payload is not the issued payload")
	}
	pqKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(fx.issuer.pq, pqKey.PublicKey().Bytes()) {
		t.Fatal("the seed is not the ML-DSA-87 key the test pins")
	}
	if !pqVerify(fx.issuer.pq, sigStructure(pqMsg.Protected, pqMsg.Payload), pqMsg.Signature) {
		t.Fatal("the pinned key does not verify the PQ half")
	}
	fx.key = pqKey
	return fx
}

// rebound signs a detached issuer half whose pair digest is SHA-384 of issued
// and whose ML-DSA-87 signature covers payload. It requires that signature to
// verify and the pinned Ed25519 key to reject issued.
func rebound(t *testing.T, fx compactFixture, issued, payload []byte) []byte {
	t.Helper()
	protected := pairBound(t, fx.protected, issued)
	detached := detachedHalf(t, fx.key, protected, payload)
	top, err := Decode(detached)
	if err != nil {
		t.Fatal(err)
	}
	sig := top.([]any)[3].([]byte)
	issuedMsg, err := ParseSign1(issued)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(protected)
	if err != nil {
		t.Fatal(err)
	}
	if problem := profileProblem(issuedMsg.Header, decoded.(Map), issuedMsg.Payload, payload, issued, ctyBlinded, false); problem != "" {
		t.Fatalf("header setup: %s", problem)
	}
	if !pqVerify(fx.issuer.pq, sigStructure(protected, payload), sig) {
		t.Fatal("the ML-DSA-87 signature does not verify")
	}
	if edVerify(fx.issuer.ed, sigStructure(issuedMsg.Protected, issuedMsg.Payload), issuedMsg.Signature) {
		t.Fatal("the classic signature verifies under the pinned key")
	}
	return detached
}

func resignTwo(t *testing.T, fx twoFixture, issued, payload []byte) []byte {
	t.Helper()
	msg, err := ParseSign1(fx.pq)
	if err != nil {
		t.Fatal(err)
	}
	protected := pairBound(t, msg.Protected, issued)
	sig, err := fx.key.SignDeterministic(sigStructure(protected, payload), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !pqVerify(fx.issuer.pq, sigStructure(protected, payload), sig) {
		t.Fatal("the ML-DSA-87 signature does not verify")
	}
	issuedMsg, err := ParseSign1(issued)
	if err != nil {
		t.Fatal(err)
	}
	if edVerify(fx.issuer.ed, sigStructure(issuedMsg.Protected, issuedMsg.Payload), issuedMsg.Signature) {
		t.Fatal("the classic signature verifies under the pinned key")
	}
	return sign1Octets(protected, payload, sig)
}

// openTwo opens one two-element plaintext whose encrypt0 receipt hash is the
// SHA-256 of issued. The disclosure record is not consulted: a changed issued
// SD-CWT is not one of its receipts, so OpenSealedDisclosure would refuse it
// as disclosure-receipt-set before this check.
func openTwo(t *testing.T, fx twoFixture, presentation, pq, issued []byte) string {
	t.Helper()
	got, code := issuedOctets(presentation)
	if code != "" || !bytes.Equal(got, issued) {
		t.Fatalf("presentation issued octets: %s", code)
	}
	sum := sha256.Sum256(issued)
	record := sealedHex(t, fx.group["record"].(map[string]any)["disclosureRecordHash"])
	plain := paddedPlaintext(presentation, pq)
	object := resealedHeader(t, fx.file, fx.object, plain, record, func(protected []byte) []byte {
		return editedHeader(t, protected, func(header Map) Map {
			return setHeader(header, labelReceiptHash, append([]byte(nil), sum[:]...))
		})
	})
	disclosed, dcode := verifyDisclosure(fx.group["disclosure"], fx.group["opening"], fx.file["policy"], sealedPins(fx.file), fx.group["heldReceiptHashes"])
	if dcode != "" {
		t.Fatal(dcode)
	}
	payload, sc := sealedPayload(object, disclosed.pair)
	if sc != "" {
		t.Fatal(sc)
	}
	parsed, pc := parseEncrypt0(payload)
	if pc != "" {
		t.Fatal(pc)
	}
	_, oc := openEncrypt0(parsed, record, sealedFileKey(t, fx.file), disclosed.pair)
	return oc
}

func otherEd25519(t *testing.T, pinned []byte) ed25519.PrivateKey {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	if bytes.HasSuffix(pinned, key.Public().(ed25519.PublicKey)) {
		t.Fatal("the other key is the pinned key")
	}
	return key
}

// The issued SD-CWT's Ed25519 signature is checked under the pinned key in
// both plaintext forms. verifyHalves refuses a bad classic half as
// classic-signature-bad. A payload change whose pair digest is rewritten to
// the new COSE_Sign1, and whose ML-DSA-87 signature verifies, is that case.
// A signature from another Ed25519 key, under the pinned kid, is the same code.
func TestSealedIssuedClassic(t *testing.T) {
	fx := loadCompact(t)

	t.Run("compact valid", func(t *testing.T) {
		if code := verifyCompactTriple(fx.presentation, fx.detached, fx.holder, fx.issued, fx.issuer); code != "" {
			t.Fatalf("code %q", code)
		}
		got := openEditedHalf(t, fx, fx.protected, fx.payload)
		if !got.OK || got.Code != "" {
			t.Fatalf("ok %v code %s", got.OK, got.Code)
		}
	})

	t.Run("compact pair rewritten for new issued bytes", func(t *testing.T) {
		msg, err := ParseSign1(fx.issued)
		if err != nil {
			t.Fatal(err)
		}
		payload := outcomeAborted(t, msg.Payload)
		issued := sign1Octets(msg.Protected, payload, msg.Signature)
		detached := rebound(t, fx, issued, payload)
		if code := verifyCompactTriple(fx.presentation, detached, fx.holder, issued, fx.issuer); code != "classic-signature-bad" {
			t.Fatalf("code %q, want classic-signature-bad", code)
		}
	})

	t.Run("compact signature by another ed25519 key", func(t *testing.T) {
		msg, err := ParseSign1(fx.issued)
		if err != nil {
			t.Fatal(err)
		}
		key := otherEd25519(t, fx.issuer.ed)
		sig := ed25519.Sign(key, sigStructure(msg.Protected, msg.Payload))
		der := append(append([]byte{}, ed25519Prefix...), key.Public().(ed25519.PublicKey)...)
		if !edVerify(der, sigStructure(msg.Protected, msg.Payload), sig) {
			t.Fatal("the other key's signature does not verify")
		}
		issued := sign1Octets(msg.Protected, msg.Payload, sig)
		detached := rebound(t, fx, issued, msg.Payload)
		if code := verifyCompactTriple(fx.presentation, detached, fx.holder, issued, fx.issuer); code != "classic-signature-bad" {
			t.Fatalf("code %q, want classic-signature-bad", code)
		}
	})

	two := loadTwoElement(t)

	t.Run("two-element valid", func(t *testing.T) {
		got := openSealedGroup(t, two.file, two.group, two.sealed)
		if !got.OK || got.Code != "" {
			t.Fatalf("ok %v code %s", got.OK, got.Code)
		}
		if code := openTwo(t, two, two.presentation, two.pq, two.issued); code != "" {
			t.Fatalf("code %q", code)
		}
	})

	t.Run("two-element pair rewritten for new issued bytes", func(t *testing.T) {
		msg, err := ParseSign1(two.issued)
		if err != nil {
			t.Fatal(err)
		}
		payload := outcomeAborted(t, msg.Payload)
		issued := sign1Octets(msg.Protected, payload, msg.Signature)
		pq := resignTwo(t, two, issued, payload)
		presentation := replaceIssued(t, two.presentation, issued)
		if code := openTwo(t, two, presentation, pq, issued); code != "classic-signature-bad" {
			t.Fatalf("code %q, want classic-signature-bad", code)
		}
	})

	t.Run("two-element signature by another ed25519 key", func(t *testing.T) {
		msg, err := ParseSign1(two.issued)
		if err != nil {
			t.Fatal(err)
		}
		key := otherEd25519(t, two.issuer.ed)
		sig := ed25519.Sign(key, sigStructure(msg.Protected, msg.Payload))
		issued := sign1Octets(msg.Protected, msg.Payload, sig)
		pq := resignTwo(t, two, issued, msg.Payload)
		presentation := replaceIssued(t, two.presentation, issued)
		if code := openTwo(t, two, presentation, pq, issued); code != "classic-signature-bad" {
			t.Fatalf("code %q, want classic-signature-bad", code)
		}
	})
}

func pinnedEd25519(t *testing.T, pinned []byte) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	if !bytes.HasSuffix(pinned, key.Public().(ed25519.PublicKey)) {
		t.Fatal("the seed is not the pinned Ed25519 key")
	}
	return key
}

func dropHeader(header Map, key any) Map {
	out := make(Map, 0, len(header))
	for _, p := range header {
		if p.Key != key {
			out = append(out, p)
		}
	}
	return out
}

// profileDetail is the string profileProblem returns for this issued SD-CWT
// and PQ half. The sealed path reports that string's code, not the detail.
func profileDetail(t *testing.T, issued, pq []byte) string {
	t.Helper()
	issuedMsg, err := ParseSign1(issued)
	if err != nil {
		t.Fatal(err)
	}
	pqMsg, err := ParseSign1(pq)
	if err != nil {
		t.Fatal(err)
	}
	return profileProblem(issuedMsg.Header, pqMsg.Header, issuedMsg.Payload, pqMsg.Payload, issued, ctyBlinded, false)
}

// issuedRebound re-signs the issued SD-CWT under edit with the pinned Ed25519
// key, rebinds the PQ half to those bytes, and re-signs that half. The classic
// signature and the ML-DSA-87 signature both verify. detail is the profile
// fault that remains.
func issuedRebound(t *testing.T, fx twoFixture, edit func(Map) Map, detail string) (presentation, pq, issued []byte) {
	t.Helper()
	msg, err := ParseSign1(fx.issued)
	if err != nil {
		t.Fatal(err)
	}
	protected := editedHeader(t, msg.Protected, edit)
	key := pinnedEd25519(t, fx.issuer.ed)
	sig := ed25519.Sign(key, sigStructure(protected, msg.Payload))
	if !edVerify(fx.issuer.ed, sigStructure(protected, msg.Payload), sig) {
		t.Fatal("the pinned key does not verify the issued signature")
	}
	issued = sign1Octets(protected, msg.Payload, sig)
	if bytes.Equal(issued, fx.issued) {
		t.Fatal("the issued SD-CWT did not change")
	}
	pqMsg, err := ParseSign1(fx.pq)
	if err != nil {
		t.Fatal(err)
	}
	pqProtected := pairBound(t, pqMsg.Protected, issued)
	pqSig, err := fx.key.SignDeterministic(sigStructure(pqProtected, msg.Payload), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !pqVerify(fx.issuer.pq, sigStructure(pqProtected, msg.Payload), pqSig) {
		t.Fatal("the ML-DSA-87 signature does not verify")
	}
	pq = sign1Octets(pqProtected, msg.Payload, pqSig)
	if got := profileDetail(t, issued, pq); got != detail {
		t.Fatalf("profile setup %q, want %s", got, detail)
	}
	presentation = replaceIssued(t, fx.presentation, issued)
	return presentation, pq, issued
}

// The two-element form runs the issuer checks the compact path runs. A PQ
// half whose header is wrong, whose pair names another receipt, or whose
// ML-DSA-87 signature does not verify is refused with that check's code. An
// issued SD-CWT signed by the pinned Ed25519 key under another alg or content
// type is pq-suite-mismatch. The valid object still opens.
func TestTwoElementIssuerHalf(t *testing.T) {
	two := loadTwoElement(t)
	other := loadCompact(t).issued
	if bytes.Equal(other, two.issued) {
		t.Fatal("the other receipt is the two-element receipt")
	}

	t.Run("valid", func(t *testing.T) {
		got := openSealedGroup(t, two.file, two.group, two.sealed)
		if !got.OK || got.Code != "" {
			t.Fatalf("ok %v code %s", got.OK, got.Code)
		}
		if code := openTwo(t, two, two.presentation, two.pq, two.issued); code != "" {
			t.Fatalf("code %q", code)
		}
	})

	t.Run("pq header alg", func(t *testing.T) {
		msg, err := ParseSign1(two.pq)
		if err != nil {
			t.Fatal(err)
		}
		protected := editedHeader(t, msg.Protected, func(header Map) Map {
			return setHeader(header, int64(1), int64(-49))
		})
		sig, err := two.key.SignDeterministic(sigStructure(protected, msg.Payload), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !pqVerify(two.issuer.pq, sigStructure(protected, msg.Payload), sig) {
			t.Fatal("the ML-DSA-87 signature does not verify")
		}
		pq := sign1Octets(protected, msg.Payload, sig)
		if got := profileDetail(t, two.issued, pq); got != "pq-alg" {
			t.Fatalf("profile setup %q, want pq-alg", got)
		}
		if code := openTwo(t, two, two.presentation, pq, two.issued); code != "pq-suite-mismatch" {
			t.Fatalf("code %q, want pq-suite-mismatch", code)
		}
	})

	t.Run("pq bound to another receipt", func(t *testing.T) {
		msg, err := ParseSign1(two.pq)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha512.Sum384(other)
		protected := editedHeader(t, msg.Protected, func(header Map) Map {
			value, ok := header.Get(pairLabel)
			if !ok {
				t.Fatal("pair")
			}
			arr := append([]any(nil), value.([]any)...)
			arr[2] = append([]byte(nil), digest[:]...)
			return setHeader(header, pairLabel, arr)
		})
		sig, err := two.key.SignDeterministic(sigStructure(protected, msg.Payload), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !pqVerify(two.issuer.pq, sigStructure(protected, msg.Payload), sig) {
			t.Fatal("the ML-DSA-87 signature does not verify")
		}
		pq := sign1Octets(protected, msg.Payload, sig)
		if got := profileDetail(t, two.issued, pq); got != "pair-digest" {
			t.Fatalf("profile setup %q, want pair-digest", got)
		}
		if code := openTwo(t, two, two.presentation, pq, two.issued); code != "pq-suite-mismatch" {
			t.Fatalf("code %q, want pq-suite-mismatch", code)
		}
	})

	t.Run("pq signature by another key", func(t *testing.T) {
		msg, err := ParseSign1(two.pq)
		if err != nil {
			t.Fatal(err)
		}
		otherKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{2}, 32))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := otherKey.SignDeterministic(sigStructure(msg.Protected, msg.Payload), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != len(msg.Signature) || pqVerify(two.issuer.pq, sigStructure(msg.Protected, msg.Payload), sig) {
			t.Fatal("the other signature is not a full signature the pinned key rejects")
		}
		pq := sign1Octets(msg.Protected, msg.Payload, sig)
		if got := profileDetail(t, two.issued, pq); got != "" {
			t.Fatalf("profile setup %q", got)
		}
		if code := openTwo(t, two, two.presentation, pq, two.issued); code != "pq-signature-bad" {
			t.Fatalf("code %q, want pq-signature-bad", code)
		}
	})

	t.Run("issued alg signed by the pinned key", func(t *testing.T) {
		presentation, pq, issued := issuedRebound(t, two, func(header Map) Map {
			return setHeader(header, int64(1), int64(-8))
		}, "classic-alg")
		if code := openTwo(t, two, presentation, pq, issued); code != "pq-suite-mismatch" {
			t.Fatalf("code %q, want pq-suite-mismatch", code)
		}
	})

	t.Run("issued content type signed by the pinned key", func(t *testing.T) {
		presentation, pq, issued := issuedRebound(t, two, func(header Map) Map {
			header = setHeader(header, int64(3), ctyKBT)
			header = dropHeader(header, hdrTyp)
			return dropHeader(header, hdrSDAlg)
		}, "content-type")
		if code := openTwo(t, two, presentation, pq, issued); code != "pq-suite-mismatch" {
			t.Fatalf("code %q, want pq-suite-mismatch", code)
		}
	})
}
