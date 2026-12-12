package cedulon

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
)

// A configured public value is a PUBLIC KEY PEM or canonical padded base64 of SPKI DER
// (draft-dogru-cedulon-pq-hybrid-01). When the PEM body is more than one line, every line
// but the last is 64 characters and the last is at most 64; a single body line may be
// longer; an empty body line is refused. Lines may end in CRLF, and the final newline is
// optional. The text is at most 4096 bytes, checked before any decode.
const (
	pemBegin = "-----BEGIN PUBLIC KEY-----"
	pemEnd   = "-----END PUBLIC KEY-----"
	textMax  = 4096
)

// The canonical SPKI envelopes: Ed25519 is 44 octets, ML-DSA-87 is 2614 (pq-hybrid-01).
var (
	ed25519Prefix = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}
	mldsa87Prefix = []byte{0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
		0x04, 0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0x00}
)

func canonicalSPKI(der []byte, mldsa bool) bool {
	if mldsa {
		return len(der) == 2614 && strings.HasPrefix(string(der), string(mldsa87Prefix))
	}
	return len(der) == 44 && strings.HasPrefix(string(der), string(ed25519Prefix))
}

func canonicalBase64(text string) ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(der) != text {
		return nil, errors.New("not canonical base64")
	}
	return der, nil
}

// publicValueDER returns the SPKI DER a public value carries.
func publicValueDER(text string) ([]byte, error) {
	if text == "" || len(text) > textMax {
		return nil, errors.New("public value length")
	}
	if !strings.HasPrefix(text, "-----BEGIN ") {
		return canonicalBase64(text)
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) < 3 || lines[0] != pemBegin || lines[len(lines)-1] != pemEnd {
		return nil, errors.New("not a PUBLIC KEY PEM")
	}
	body := lines[1 : len(lines)-1]
	for i, l := range body {
		if l == "" {
			return nil, errors.New("empty PEM line")
		}
		if len(body) > 1 && ((i < len(body)-1 && len(l) != 64) || len(l) > 64) {
			return nil, errors.New("PEM line width")
		}
	}
	return canonicalBase64(strings.Join(body, ""))
}

// sameNumber reports whether a JSON number token has the binary64 value of a decoded
// integer (RFC 8785, pq-hybrid-01). A non-finite value is refused.
func sameNumber(n json.Number, d int64) bool {
	f, err := strconv.ParseFloat(string(n), 64)
	return err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) && f == float64(d)
}
