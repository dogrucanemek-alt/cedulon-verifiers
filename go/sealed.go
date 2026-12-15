package cedulon

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"unicode/utf8"
)

// A sealed disclosure is a hybrid COSE_Sign1 whose payload is one
// COSE_Encrypt0. HPKE is MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM,
// Base mode, with an empty info. Each object is a separate context.

const (
	ctySealed        = "application/cedulon-sealed-disclosure"
	coseAlgHPKE      = int64(-65601)
	labelEK          = int64(-4)
	labelStatement   = int64(-71001)
	labelReceiptHash = int64(-71002)
	labelKCWT        = int64(13)
	labelPresented   = int64(-71011)
	labelPad         = int64(-71012)
	ekLen            = 1665
	plaintextMax     = 14336
	padBlock         = 1024
	sealedObjectsMax = 256
)

// SealedResult is the opening of one disclosure's sealed objects.
// Code is empty when they open. ReceiptHashes and Plaintexts follow the
// receipt hashes of the verified disclosure record. The presentation's
// claims are not decoded.
type SealedResult struct {
	OK            bool
	Code          string
	Recipient     string
	RecordHash    string
	ReceiptHashes []string
	Plaintexts    [][]byte
}

// OpenSealedDisclosure verifies the disclosure record and opens each sealed
// object under the pair that verification selected. kemStatementHash is the
// SHA-256 of the recipient's KEM key statement, and recipientPrivateKey is
// the 32-octet MLKEM1024-P384 private key.
//
// Every envelope is verified, and every COSE_Encrypt0 parsed, before any value
// is compared. The objects may come in any order: each must name, in its
// protected receiptHash, a receipt the record lists and no other object
// names, and each listed receipt must have its object. Each object is opened
// in its own HPKE context, and the presentation inside must carry the receipt
// the object names: the SHA-256 of the issued SD-CWT is that receipt hash.
// The presentation's signatures, key binding and claims are not verified.
func OpenSealedDisclosure(opening, disclosure, policy, pins, held any, kemStatementHash, recipientPrivateKey []byte, sealed []any) SealedResult {
	disclosed, code := verifyDisclosure(disclosure, opening, policy, pins, held)
	if code != "" {
		return SealedResult{Code: code}
	}
	recordHash, err := hex.DecodeString(disclosed.digest)
	if err != nil || len(recordHash) != 32 {
		return SealedResult{Code: "disclosure-encoding"}
	}
	if len(sealed) > sealedObjectsMax {
		return SealedResult{Code: "disclosure-encoding"}
	}
	if len(sealed) == 0 {
		return SealedResult{Code: "disclosure-receipt-set"}
	}
	listed := make(map[string]bool, len(disclosed.body.hashes))
	for _, h := range disclosed.body.hashes {
		octets, err := hex.DecodeString(h)
		if err != nil || len(octets) != 32 {
			return SealedResult{Code: "disclosure-receipt-set"}
		}
		listed[string(octets)] = true
	}
	objects := make([]encrypt0, len(sealed))
	for i, object := range sealed {
		payload, code := sealedPayload(object, disclosed.pair)
		if code != "" {
			return SealedResult{Code: code}
		}
		if objects[i], code = parseEncrypt0(payload); code != "" {
			return SealedResult{Code: code}
		}
	}
	named := make(map[string]int, len(objects))
	for _, object := range objects {
		named[string(object.receipt)]++
	}
	opened := make(map[string][]byte, len(objects))
	for _, object := range objects {
		receipt := string(object.receipt)
		if !bytes.Equal(object.kid, []byte(disclosed.body.recipient)) {
			return SealedResult{Code: "disclosure-kid"}
		}
		if !bytes.Equal(object.statement, kemStatementHash) {
			return SealedResult{Code: "disclosure-statement-hash"}
		}
		if !listed[receipt] || named[receipt] != 1 {
			return SealedResult{Code: "disclosure-receipt-set"}
		}
		pt, code := openEncrypt0(object, recordHash, recipientPrivateKey)
		if code != "" {
			return SealedResult{Code: code}
		}
		opened[receipt] = pt
	}
	plaintexts := make([][]byte, len(disclosed.body.hashes))
	for i, h := range disclosed.body.hashes {
		octets, _ := hex.DecodeString(h)
		pt, ok := opened[string(octets)]
		if !ok {
			return SealedResult{Code: "disclosure-receipt-set"}
		}
		plaintexts[i] = pt
	}
	return SealedResult{
		OK:            true,
		Recipient:     disclosed.body.recipient,
		RecordHash:    disclosed.digest,
		ReceiptHashes: append([]string(nil), disclosed.body.hashes...),
		Plaintexts:    plaintexts,
	}
}

func sealedPayload(object any, pair pin) ([]byte, string) {
	obj, ok := asMap(object)
	if !ok || !isHybridOne(obj["hybrid"]) {
		return nil, "disclosure-envelope-unsigned"
	}
	// The envelope holds the three wrapper members and no other.
	for name := range obj {
		if name != "hybrid" && name != "receipt" && name != "pqCoseHex" {
			return nil, "disclosure-envelope-unsigned"
		}
	}
	receipt, ok := asMap(obj["receipt"])
	if !ok {
		return nil, "disclosure-envelope-unsigned"
	}
	pqHex, pqOK := obj["pqCoseHex"].(string)
	if !pqOK || pqHex == "" {
		return nil, "pq-signature-missing"
	}
	coseHex, ok := receipt["coseHex"].(string)
	if !ok || coseHex == "" {
		return nil, "disclosure-envelope-unsigned"
	}
	msg, classic, code := readClassicUnits(coseHex, ctySealed, "disclosure-envelope-unsigned", false)
	if code != "" {
		return nil, "disclosure-envelope-unsigned"
	}
	pqMsg, code := pqSuiteUnits(classic, msg, pqHex, ctySealed)
	if code != "" {
		if code == "pq-signature-missing" {
			return nil, code
		}
		return nil, "disclosure-envelope-unsigned"
	}
	ck, _ := msg.Header.Get(int64(4))
	qk, _ := pqMsg.Header.Get(int64(4))
	ckb, ok1 := ck.([]byte)
	qkb, ok2 := qk.([]byte)
	if !ok1 || !ok2 || !bytes.Equal(ckb, kidOf(pair.ed)) || !bytes.Equal(qkb, kidOf(pair.pq)) {
		return nil, "disclosure-envelope-unsigned"
	}
	if !VerifySign1DER(msg, pair.ed, ctySealed) || pqSignature(pqMsg, pair.pq) != "" {
		return nil, "disclosure-envelope-unsigned"
	}
	return msg.Payload, ""
}

type encrypt0 struct {
	protected, kid, statement, receipt, ek, ciphertext []byte
}

// openEncrypt0 opens one parsed object whose values match the record, then
// checks that the presentation inside is the receipt its header names.
func openEncrypt0(parsed encrypt0, recordHash, privateKey []byte) ([]byte, string) {
	// RFC 9052 Enc_structure, context "Encrypt0". The external_aad is the
	// disclosure record hash. A new recipient starts at sequence zero, so
	// this object's ciphertext is not the next seal of another object.
	aad := Encode([]any{"Encrypt0", parsed.protected, recordHash})
	sk, err := hpke.MLKEM1024P384().NewPrivateKey(privateKey)
	if err != nil {
		return nil, "disclosure-open-failed"
	}
	recipient, err := hpke.NewRecipient(parsed.ek, sk, hpke.HKDFSHA384(), hpke.AES256GCM(), nil)
	if err != nil {
		return nil, "disclosure-open-failed"
	}
	pt, err := recipient.Open(aad, parsed.ciphertext)
	if err != nil {
		return nil, "disclosure-open-failed"
	}
	presentation, code := sealedPresentation(pt)
	if code != "" {
		return nil, code
	}
	issued, code := issuedOctets(presentation)
	if code != "" {
		return nil, code
	}
	if digest := sha256.Sum256(issued); !bytes.Equal(digest[:], parsed.receipt) {
		return nil, "disclosure-receipt-set"
	}
	return pt, ""
}

// sealedPresentation reads the padded plaintext {-71011: [presentation,
// pqHalf], -71012: pad}: the pad is the smallest run of zero octets that,
// with its own head, brings the map to a multiple of 1024 octets.
func sealedPresentation(octets []byte) ([]byte, string) {
	if len(octets) > plaintextMax {
		return nil, "disclosure-too-large"
	}
	value, err := Decode(octets)
	if err != nil {
		return nil, "disclosure-encoding"
	}
	m, ok := value.(Map)
	if !ok {
		return nil, "disclosure-encoding"
	}
	for _, p := range m {
		if p.Key != labelPresented && p.Key != labelPad {
			return nil, "disclosure-padding"
		}
	}
	parts, hasParts := m.Get(labelPresented)
	padValue, hasPad := m.Get(labelPad)
	if !hasParts || !hasPad {
		return nil, "disclosure-padding"
	}
	pair, ok := parts.([]any)
	if !ok || len(pair) == 0 || len(pair) > 2 {
		return nil, "disclosure-encoding"
	}
	presentation, ok := pair[0].([]byte)
	if !ok {
		return nil, "disclosure-encoding"
	}
	if len(pair) < 2 {
		return nil, "pq-signature-missing"
	}
	pqHalf, ok := pair[1].([]byte)
	if !ok {
		return nil, "disclosure-encoding"
	}
	if len(pqHalf) == 0 {
		return nil, "pq-signature-missing"
	}
	pad, ok := padValue.([]byte)
	if !ok {
		return nil, "disclosure-encoding"
	}
	if len(octets)%padBlock != 0 || len(pad) != padLen(unpaddedLen(len(presentation), len(pqHalf))) {
		return nil, "disclosure-padding"
	}
	for _, octet := range pad {
		if octet != 0 {
			return nil, "disclosure-padding"
		}
	}
	return presentation, ""
}

// headLen is the octet length of a CBOR head for argument n.
func headLen(n int) int {
	switch {
	case n < 24:
		return 1
	case n < 1<<8:
		return 2
	case n < 1<<16:
		return 3
	case int64(n) < 1<<32:
		return 5
	}
	return 9
}

// unpaddedLen is the plaintext map without the pad: the map head, two
// five-octet keys, the array head, and the two byte strings.
func unpaddedLen(presentation, pqHalf int) int {
	return 1 + 5 + 1 + headLen(presentation) + presentation + headLen(pqHalf) + pqHalf + 5
}

// padLen is the smallest pad that brings unpadded octets, with the pad's own
// head, to a multiple of 1024.
func padLen(unpadded int) int {
	missing := (padBlock - unpadded%padBlock) % padBlock
	for _, room := range []int{missing, missing + padBlock} {
		for head := 1; head <= 3; head++ {
			if pad := room - head; pad >= 0 && headLen(pad) == head {
				return pad
			}
		}
	}
	return -1
}

// issuedOctets is the issued SD-CWT a presentation carries in the protected
// kcwt (13) of its key binding token, with the empty unprotected header it
// was issued with: the octets whose SHA-256 is the receipt hash.
func issuedOctets(presentation []byte) ([]byte, string) {
	const missing = "missing-kbt"
	outer, err := Decode(presentation)
	if err != nil {
		return nil, missing
	}
	kbt, ok := outer.([]any)
	if !ok || len(kbt) != 4 {
		return nil, missing
	}
	protected, ok := kbt[0].([]byte)
	_, unprotectedOK := kbt[1].(Map)
	_, payloadOK := kbt[2].([]byte)
	_, signatureOK := kbt[3].([]byte)
	if !ok || !unprotectedOK || !payloadOK || !signatureOK {
		return nil, missing
	}
	decoded, err := Decode(protected)
	if err != nil {
		return nil, missing
	}
	header, ok := decoded.(Map)
	if !ok {
		return nil, missing
	}
	kcwt, _ := header.Get(labelKCWT)
	issued, ok := kcwt.([]any)
	if !ok || len(issued) != 4 {
		return nil, missing
	}
	issuedProtected, ok := issued[0].([]byte)
	_, issuedUnprotectedOK := issued[1].(Map)
	payload, payloadOK := issued[2].([]byte)
	signature, signatureOK := issued[3].([]byte)
	if !ok || !issuedUnprotectedOK || !payloadOK || !signatureOK {
		return nil, missing
	}
	out := append([]byte{0x84}, Encode(issuedProtected)...)
	out = append(out, 0xa0)
	out = append(out, Encode(payload)...)
	return append(out, Encode(signature)...), ""
}

func parseEncrypt0(payload []byte) (encrypt0, string) {
	outer, err := Decode(payload)
	if err != nil {
		return encrypt0{}, "disclosure-encoding"
	}
	arr, ok := outer.([]any)
	if !ok || len(arr) != 3 {
		return encrypt0{}, "disclosure-encoding"
	}
	protected, ok := arr[0].([]byte)
	if !ok {
		return encrypt0{}, "disclosure-encoding"
	}
	unprotected, ok := arr[1].(Map)
	if !ok {
		return encrypt0{}, "disclosure-encoding"
	}
	if arr[2] == nil {
		return encrypt0{}, "disclosure-encoding"
	}
	ciphertext, ok := arr[2].([]byte)
	if !ok {
		return encrypt0{}, "disclosure-encoding"
	}
	var header Map
	if len(protected) == 0 {
		header = Map{}
	} else {
		decoded, err := Decode(protected)
		if err != nil {
			return encrypt0{}, "disclosure-encoding"
		}
		header, ok = decoded.(Map)
		if !ok {
			return encrypt0{}, "disclosure-encoding"
		}
	}
	kid, code := headerBytes(header, int64(4), "disclosure-kid")
	if code != "" {
		return encrypt0{}, code
	}
	if len(kid) == 0 || !utf8.Valid(kid) {
		return encrypt0{}, "disclosure-kid"
	}
	statement, code := headerBytes(header, labelStatement, "disclosure-statement-hash")
	if code != "" || len(statement) != 32 {
		if code == "" {
			code = "disclosure-statement-hash"
		}
		return encrypt0{}, code
	}
	receipt, code := headerBytes(header, labelReceiptHash, "disclosure-receipt-set")
	if code != "" || len(receipt) != 32 {
		if code == "" {
			code = "disclosure-receipt-set"
		}
		return encrypt0{}, code
	}
	ek, code := headerBytes(unprotected, labelEK, "disclosure-ek")
	if code != "" || len(ek) != ekLen {
		if code == "" {
			code = "disclosure-ek"
		}
		return encrypt0{}, code
	}
	if code = headerLabels(header, map[int64]bool{1: true, 4: true, labelStatement: true, labelReceiptHash: true}); code != "" {
		return encrypt0{}, code
	}
	if code = headerLabels(unprotected, map[int64]bool{labelEK: true}); code != "" {
		return encrypt0{}, code
	}
	alg, present := header.Get(int64(1))
	n, isInt := alg.(int64)
	if !present || !isInt {
		return encrypt0{}, "disclosure-header"
	}
	if n != coseAlgHPKE {
		return encrypt0{}, "disclosure-alg"
	}
	return encrypt0{protected, kid, statement, receipt, ek, ciphertext}, ""
}

func headerBytes(h Map, label int64, code string) ([]byte, string) {
	v, ok := h.Get(label)
	if !ok {
		return nil, code
	}
	b, ok := v.([]byte)
	if !ok {
		return nil, code
	}
	return b, ""
}

func headerLabels(h Map, allowed map[int64]bool) string {
	for _, p := range h {
		k, ok := p.Key.(int64)
		if !ok || !allowed[k] {
			return "disclosure-header"
		}
	}
	return ""
}
