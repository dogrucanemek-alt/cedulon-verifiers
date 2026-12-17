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
// A two-element plaintext is checked for a present PQ half and that hash.
// The issued SD-CWT and that PQ half then run the same issuer checks as the
// compact path: the issued header's profile and key lookup, the Ed25519
// signature, and the PQ half's header, pair binding and ML-DSA-87 signature.
// A profile or pair fault is pq-suite-mismatch. A kid that is not the issuer
// key verification selected is issuer-key-mismatch. A bad Ed25519 signature
// is classic-signature-bad. A bad ML-DSA-87 signature is pq-signature-bad.
// The presentation's other signatures and claims are not checked. One whose
// issued payload names claim -71101 is refused as pq-signature-missing. A
// three-element plaintext is the compact triple [presentation,
// detachedIssuerHalf, holderPqHalf]. The issuer half's null payload is
// restored from that issued SD-CWT, and the restored half runs those same
// issuer checks. The holder half is checked under the ML-DSA-87 key claim
// -71101 of the issued payload names.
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
		pt, code := openEncrypt0(object, recordHash, recipientPrivateKey, disclosed.pair)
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
// Both plaintext forms run the issuer checks before the receipt is accepted.
// A compact triple then checks the holder half. A two-element plaintext
// whose issued payload names a holder key is pq-signature-missing.
func openEncrypt0(parsed encrypt0, recordHash, privateKey []byte, issuer pin) ([]byte, string) {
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
	plain, code := sealedPresentation(pt)
	if code != "" {
		return nil, code
	}
	issued, code := issuedOctets(plain.presentation)
	if code != "" {
		return nil, code
	}
	if digest := sha256.Sum256(issued); !bytes.Equal(digest[:], parsed.receipt) {
		return nil, "disclosure-receipt-set"
	}
	if plain.triple {
		if code = verifyCompactTriple(plain.presentation, plain.detached, plain.holder, issued, issuer); code != "" {
			return nil, code
		}
	} else if code = verifyTwoElement(plain.pq, issued, issuer); code != "" {
		return nil, code
	}
	return pt, ""
}

// sealedPlain is one opened plaintext. A two-element form carries the PQ
// half. A compact triple sets triple and carries the detached issuer half
// and the holder half.
type sealedPlain struct {
	presentation []byte
	pq           []byte
	detached     []byte
	holder       []byte
	triple       bool
}

// sealedPresentation reads the padded plaintext {-71011: parts, -71012: pad}.
// parts is [presentation, pqHalf] or the compact triple [presentation,
// detachedIssuerHalf, holderPqHalf]. The pad is the smallest run of zero
// octets that, with its own head, brings the map to a multiple of 1024
// octets, computed from the stored lengths.
func sealedPresentation(octets []byte) (sealedPlain, string) {
	if len(octets) > plaintextMax {
		return sealedPlain{}, "disclosure-too-large"
	}
	value, err := Decode(octets)
	if err != nil {
		return sealedPlain{}, "disclosure-encoding"
	}
	m, ok := value.(Map)
	if !ok {
		return sealedPlain{}, "disclosure-encoding"
	}
	for _, p := range m {
		if p.Key != labelPresented && p.Key != labelPad {
			return sealedPlain{}, "disclosure-padding"
		}
	}
	parts, hasParts := m.Get(labelPresented)
	padValue, hasPad := m.Get(labelPad)
	if !hasParts || !hasPad {
		return sealedPlain{}, "disclosure-padding"
	}
	list, ok := parts.([]any)
	if !ok || len(list) == 0 || len(list) > 3 {
		return sealedPlain{}, "disclosure-encoding"
	}
	elems := make([][]byte, len(list))
	for i, item := range list {
		b, ok := item.([]byte)
		if !ok {
			return sealedPlain{}, "disclosure-encoding"
		}
		elems[i] = b
	}
	if len(elems) == 1 || (len(elems) == 2 && len(elems[1]) == 0) || (len(elems) == 3 && len(elems[2]) == 0) {
		return sealedPlain{}, "pq-signature-missing"
	}
	pad, ok := padValue.([]byte)
	if !ok {
		return sealedPlain{}, "disclosure-encoding"
	}
	lengths := make([]int, len(elems))
	for i, elem := range elems {
		lengths[i] = len(elem)
	}
	if len(octets)%padBlock != 0 || len(pad) != padLen(unpaddedLens(lengths)) {
		return sealedPlain{}, "disclosure-padding"
	}
	for _, octet := range pad {
		if octet != 0 {
			return sealedPlain{}, "disclosure-padding"
		}
	}
	out := sealedPlain{presentation: elems[0]}
	if len(elems) == 2 {
		out.pq = elems[1]
	}
	if len(elems) == 3 {
		out.triple = true
		out.detached = elems[1]
		out.holder = elems[2]
	}
	return out, ""
}

// verifyCompactTriple checks the restored issuer half with the same issuer
// checks as the two-element form, then the holder half under the key claim
// -71101 names.
func verifyCompactTriple(presentation, detached, holder, issued []byte, issuer pin) string {
	protected, payload, signature, code := restoreIssuerHalf(detached, issued)
	if code != "" {
		return code
	}
	pq, code := restoredPQHalf(protected, payload, signature)
	if code != "" {
		return code
	}
	if code = verifyIssuerHalves(issued, pq, issuer); code != "" {
		return code
	}
	rawKey, code := holderKeyFromIssued(issued)
	if code != "" {
		return code
	}
	if verdict := verifyHolderHalf(presentation, hex.EncodeToString(holder), rawKey); !verdict.OK {
		return verdict.Code
	}
	return ""
}

// verifyIssuerHalves checks an issued SD-CWT and its PQ half the way a hybrid
// SD-CWT is checked: the header profile, the key lookup, then the Ed25519
// signature and the ML-DSA-87 signature. profileProblem's detail is reported
// as pq-suite-mismatch. findFull and verifyHalves keep their codes.
func verifyIssuerHalves(issued []byte, pq *Sign1, issuer pin) string {
	issuedMsg, err := ParseSign1(issued)
	if err != nil {
		return "disclosure-encoding"
	}
	if profileProblem(issuedMsg.Header, pq.Header, issuedMsg.Payload, pq.Payload, issued, ctyBlinded, false) != "" {
		return "pq-suite-mismatch"
	}
	_, verdict := findFull(issuedMsg.Header, pq.Header, []fullPin{{ed: issuer.ed, pq: issuer.pq}})
	if !verdict.OK {
		return verdict.Code
	}
	if verdict := verifyHalves(issuedMsg, pq, fullPin{ed: issuer.ed, pq: issuer.pq}); !verdict.OK {
		return verdict.Code
	}
	return ""
}

// verifyTwoElement checks the PQ half beside the presentation. The issuer
// checks are verifyIssuerHalves. A payload that names claim -71101 has no
// holder half here, so it is pq-signature-missing. An unreadable PQ half is
// the PQ half's decode refusal.
func verifyTwoElement(pqHalf, issued []byte, issuer pin) string {
	pq, err := ParseSign1(pqHalf)
	if err != nil {
		return "pq-signature-bad"
	}
	if code := verifyIssuerHalves(issued, pq, issuer); code != "" {
		return code
	}
	if issuedNamesHolderKey(issued) {
		return "pq-signature-missing"
	}
	return ""
}

// restoredPQHalf is the issuer half with its payload restored, as a Sign1.
// An unreadable protected header is the PQ half's decode refusal.
func restoredPQHalf(protected, payload, signature []byte) (*Sign1, string) {
	decoded, err := Decode(protected)
	header, ok := decoded.(Map)
	if err != nil || !ok {
		return nil, "pq-signature-bad"
	}
	return &Sign1{Protected: protected, Header: header, Payload: payload, Signature: signature}, ""
}

// restoreIssuerHalf reads a detached issuer half whose payload is the CBOR
// simple null and returns its protected header, the issued payload, and the
// signature. Any other payload is disclosure-encoding.
func restoreIssuerHalf(detached, issued []byte) ([]byte, []byte, []byte, string) {
	top, err := Decode(detached)
	if err != nil {
		return nil, nil, nil, "disclosure-encoding"
	}
	arr, ok := top.([]any)
	if !ok || len(arr) != 4 {
		return nil, nil, nil, "disclosure-encoding"
	}
	protected, okP := arr[0].([]byte)
	unprotected, okU := arr[1].(Map)
	signature, okS := arr[3].([]byte)
	if !okP || !okU || len(unprotected) != 0 || !okS || len(signature) == 0 || arr[2] != nil {
		return nil, nil, nil, "disclosure-encoding"
	}
	msg, err := ParseSign1(issued)
	if err != nil || len(msg.Payload) == 0 {
		return nil, nil, nil, "disclosure-encoding"
	}
	return protected, msg.Payload, signature, ""
}

func issuedClaims(issued []byte) (Map, bool) {
	msg, err := ParseSign1(issued)
	if err != nil {
		return nil, false
	}
	decoded, err := decodeLoose(msg.Payload)
	claims, ok := decoded.(Map)
	if err != nil || !ok {
		return nil, false
	}
	return claims, true
}

func issuedNamesHolderKey(issued []byte) bool {
	claims, ok := issuedClaims(issued)
	if !ok {
		return false
	}
	_, present := claims.Get(int64(-71101))
	return present
}

func holderKeyFromIssued(issued []byte) ([]byte, string) {
	claims, ok := issuedClaims(issued)
	if !ok {
		return nil, "disclosure-encoding"
	}
	confirmation, present := claims.Get(int64(-71101))
	if !present {
		return nil, "pq-signature-missing"
	}
	raw, ok := holderRaw(confirmation)
	if !ok {
		return nil, "pq-suite-mismatch"
	}
	return raw, ""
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

// unpaddedLen is the two-element plaintext map without the pad.
func unpaddedLen(presentation, pqHalf int) int {
	return unpaddedLens([]int{presentation, pqHalf})
}

// unpaddedLens is the plaintext map without the pad: the map head, two
// five-octet keys, the array head, and one byte string for each stored length.
// The array head is one octet; the forms read here hold two or three elements.
func unpaddedLens(lengths []int) int {
	n := 1 + 5 + 1 + 5
	for _, length := range lengths {
		n += headLen(length) + length
	}
	return n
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
