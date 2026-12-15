package cedulon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"unicode/utf16"
)

const (
	ctyReceipt    = "application/cedulon-receipt+cbor"
	ctyCheckpoint = "application/cedulon-checkpoint+cbor"
	ctyManifest   = "application/cedulon-manifest+cbor"
)

// Sign1 is an untagged COSE_Sign1 with an empty unprotected header.
type Sign1 struct {
	Protected []byte
	Header    Map
	Payload   []byte
	Signature []byte
}

// utf16Units is the UTF-16 length of s. Receipts keep byte length.
func utf16Units(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func hexBytesUnits(s string, n int) ([]byte, error) {
	if n%2 == 1 {
		return nil, Refusal("hex-odd")
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
			return nil, Refusal("hex-not-lowercase")
		default:
			return nil, Refusal("hex-not-hex")
		}
	}
	return hex.DecodeString(s)
}

// HexBytes reads the lowercase hex an object travels as. The odd check counts bytes.
func HexBytes(v any) ([]byte, error) {
	s, ok := v.(string)
	if !ok {
		return nil, Refusal("hex-not-hex")
	}
	return hexBytesUnits(s, len(s))
}

// ParseSign1 decodes the COSE_Sign1 structure without judging the protected header's contents.
func ParseSign1(octets []byte) (*Sign1, error) {
	outer, err := Decode(octets)
	if err != nil {
		return nil, err
	}
	arr, ok := outer.([]any)
	if !ok {
		return nil, Refusal("cbor-not-array")
	}
	if len(arr) != 4 {
		return nil, Refusal("cose-sign1-length")
	}
	protected, ok1 := arr[0].([]byte)
	payload, ok2 := arr[2].([]byte)
	signature, ok3 := arr[3].([]byte)
	if !ok1 || !ok2 || !ok3 {
		return nil, Refusal("cose-sign1-types")
	}
	if u, ok := arr[1].(Map); !ok || len(u) != 0 {
		return nil, Refusal("cose-sign1-unprotected")
	}
	h, err := Decode(protected)
	if err != nil {
		return nil, err
	}
	header, ok := h.(Map)
	if !ok {
		return nil, Refusal("cose-protected-header")
	}
	return &Sign1{protected, header, payload, signature}, nil
}

func critOK(h Map) bool {
	v, present := h.Get(int64(2))
	if !present {
		return true
	}
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return false
	}
	seen := map[int64]bool{}
	for _, e := range list {
		label, ok := e.(int64)
		if !ok || (label != 1 && label != 3 && label != 4) || seen[label] {
			return false
		}
		if _, has := h.Get(label); !has {
			return false
		}
		seen[label] = true
	}
	return true
}

// ParseClassic is ParseSign1 plus the classic profile header: alg -19, a text content type, a byte-string kid, a valid crit.
func ParseClassic(octets []byte) (*Sign1, error) {
	msg, err := ParseSign1(octets)
	if err != nil {
		return nil, err
	}
	alg, _ := msg.Header.Get(int64(1))
	cty, _ := msg.Header.Get(int64(3))
	kid, _ := msg.Header.Get(int64(4))
	if alg != int64(-19) {
		return nil, Refusal("cose-protected-header")
	}
	if _, ok := cty.(string); !ok {
		return nil, Refusal("cose-protected-header")
	}
	if _, ok := kid.([]byte); !ok {
		return nil, Refusal("cose-protected-header")
	}
	if !critOK(msg.Header) {
		return nil, Refusal("cose-protected-header")
	}
	return msg, nil
}

func ed25519Key(text string) (ed25519.PublicKey, []byte, error) {
	der, err := publicValueDER(text)
	if err != nil {
		return nil, nil, err
	}
	if !canonicalSPKI(der, false) {
		return nil, nil, errors.New("SPKI is not the canonical envelope")
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, nil, errors.New("not Ed25519")
	}
	if again, err := x509.MarshalPKIXPublicKey(pub); err != nil || !bytes.Equal(again, der) {
		return nil, nil, errors.New("SPKI is not canonical")
	}
	return pub, der, nil
}

func kidOf(der []byte) []byte {
	sum := sha256.Sum256(der)
	return sum[:8]
}

func sigStructure(protected, payload []byte) []byte {
	return Encode([]any{"Signature1", protected, []byte{}, payload})
}

// VerifySign1DER checks the content type, the kid against the SPKI, and the Ed25519 signature.
func VerifySign1DER(msg *Sign1, der []byte, contentType string) bool {
	if cty, _ := msg.Header.Get(int64(3)); cty != contentType {
		return false
	}
	if !canonicalSPKI(der, false) {
		return false
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return false
	}
	kid, _ := msg.Header.Get(int64(4))
	kb, ok := kid.([]byte)
	if !ok || !bytes.Equal(kb, kidOf(der)) {
		return false
	}
	return ed25519.Verify(pub, sigStructure(msg.Protected, msg.Payload), msg.Signature)
}

// VerifySign1 checks the content type, the kid against the pin, and the Ed25519 signature.
func VerifySign1(msg *Sign1, pinPem, contentType string) bool {
	if cty, _ := msg.Header.Get(int64(3)); cty != contentType {
		return false
	}
	pub, der, err := ed25519Key(pinPem)
	if err != nil {
		return false
	}
	kid, _ := msg.Header.Get(int64(4))
	if k, ok := kid.([]byte); !ok || string(k) != string(kidOf(der)) {
		return false
	}
	return ed25519.Verify(pub, sigStructure(msg.Protected, msg.Payload), msg.Signature)
}

// ObjectHash is SHA-256 of the untagged COSE_Sign1 octets, lowercase hex.
func ObjectHash(octets []byte) string {
	sum := sha256.Sum256(octets)
	return hex.EncodeToString(sum[:])
}
