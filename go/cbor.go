// Package cedulon verifies Cedulon spend receipts, epoch checkpoints and
// hybrid (Ed25519 + ML-DSA-87) evidence, written from the IETF drafts
// draft-dogru-cedulon-core, -checkpoint and -pq-hybrid, with the standard
// library only.
package cedulon

import (
	"bytes"
	"encoding/binary"
	"unicode/utf8"
)

// Decoder floors of the presented form.
const (
	maxInput  = 65536
	maxDepth  = 16
	maxItems  = 4096
	maxString = 16384
	maxSafe   = 1<<53 - 1
)

// Refusal is a named refusal of the draft's Appendix B.
type Refusal string

func (r Refusal) Error() string { return string(r) }

// Pair is one key/value of a decoded map, in encoded order.
type Pair struct {
	Key   any
	Value any
}

// Map is a decoded CBOR map.
type Map []Pair

// Get returns the value under key (an int64 or a string) and whether it is present.
func (m Map) Get(key any) (any, bool) {
	for _, p := range m {
		if p.Key == key {
			return p.Value, true
		}
	}
	return nil, false
}

// Decode reads exactly one deterministic CBOR item.
func Decode(data []byte) (any, error) {
	if len(data) > maxInput {
		return nil, Refusal("cbor-too-large")
	}
	v, end, err := item(data, 0, 0)
	if err != nil {
		return nil, err
	}
	if end != len(data) {
		return nil, Refusal("cbor-trailing")
	}
	return v, nil
}

func argument(data []byte, pos int, info byte) (uint64, int, error) {
	if info < 24 {
		return uint64(info), pos, nil
	}
	if info >= 28 {
		return 0, pos, Refusal("cbor-indefinite")
	}
	width := map[byte]int{24: 1, 25: 2, 26: 4, 27: 8}[info]
	if pos+width > len(data) {
		return 0, pos, Refusal("cbor-eof")
	}
	var v uint64
	for _, b := range data[pos : pos+width] {
		v = v<<8 | uint64(b)
	}
	floor := map[byte]uint64{24: 24, 25: 0x100, 26: 0x10000, 27: 0x100000000}[info]
	if v < floor {
		return 0, pos, Refusal("cbor-non-deterministic")
	}
	return v, pos + width, nil
}

func item(data []byte, pos, depth int) (any, int, error) {
	if depth > maxDepth {
		return nil, pos, Refusal("cbor-too-deep")
	}
	if pos >= len(data) {
		return nil, pos, Refusal("cbor-eof")
	}
	head := data[pos]
	major, info := head>>5, head&0x1f
	pos++
	switch major {
	case 7:
		switch info {
		case 20:
			return false, pos, nil
		case 21:
			return true, pos, nil
		case 22:
			return nil, pos, nil
		}
		// A float, any other simple value, a reserved value or a break is not in the profile.
		return nil, pos, Refusal("cbor-unsupported")
	case 6:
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
		// -1 - arg must be at least -(2^53-1), so arg is at most 2^53-2.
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
			v, pos, err = item(data, pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			out = append(out, v)
		}
		return out, pos, nil
	}
	// major 5: a map
	if arg > maxItems {
		return nil, pos, Refusal("cbor-too-large")
	}
	out := make(Map, 0, arg)
	var previous []byte
	for i := uint64(0); i < arg; i++ {
		start := pos
		var k, v any
		k, pos, err = item(data, pos, depth+1)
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
		previous = encoded
		v, pos, err = item(data, pos, depth+1)
		if err != nil {
			return nil, pos, err
		}
		out = append(out, Pair{k, v})
	}
	return out, pos, nil
}

// Encode is the deterministic encoding of the profile's types (used for Sig_structure and the pair label).
func Encode(v any) []byte {
	switch x := v.(type) {
	case nil:
		return []byte{0xf6}
	case bool:
		if x {
			return []byte{0xf5}
		}
		return []byte{0xf4}
	case int64:
		if x >= 0 {
			return head(0, uint64(x))
		}
		return head(1, uint64(-1-x))
	case int:
		return Encode(int64(x))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			out = append(out, Encode(e)...)
		}
		return out
	}
	panic("not a profile type")
}

func head(major byte, arg uint64) []byte {
	switch {
	case arg < 24:
		return []byte{major<<5 | byte(arg)}
	case arg < 1<<8:
		return []byte{major<<5 | 24, byte(arg)}
	case arg < 1<<16:
		b := []byte{major<<5 | 25, 0, 0}
		binary.BigEndian.PutUint16(b[1:], uint16(arg))
		return b
	case arg < 1<<32:
		b := []byte{major<<5 | 26, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(arg))
		return b
	}
	b := []byte{major<<5 | 27, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint64(b[1:], arg)
	return b
}
