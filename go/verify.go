package cedulon

import "errors"

// Result is a verdict and, when it is a refusal, its name.
type Result struct {
	OK     bool
	Reason string
	Claims map[string]any
	Hash   string
}

func reason(err error) string {
	var r Refusal
	if errors.As(err, &r) {
		return string(r)
	}
	return err.Error()
}

// VerifyReceipt verifies a presented Spend Receipt (a JSON object) under the pinned issuer key.
func VerifyReceipt(presented any, pinPem string) Result {
	p, ok := presented.(map[string]any)
	if !ok {
		return Result{Reason: "presented-object-malformed"}
	}
	if p["encoding"] != "cose" {
		return Result{Reason: "receipt-not-cose"}
	}
	octets, err := HexBytes(p["coseHex"])
	if err != nil {
		return Result{Reason: reason(err)}
	}
	msg, err := ParseClassic(octets)
	if err != nil {
		return Result{Reason: reason(err)}
	}
	if !VerifySign1(msg, pinPem, ctyReceipt) {
		return Result{Reason: "signature"}
	}
	claims, err := DecodeReceiptClaims(msg.Payload)
	if err != nil {
		return Result{Reason: reason(err)}
	}
	if !SameJSON(p["claims"], claims) {
		return Result{Reason: "claims-differ"}
	}
	return Result{OK: true, Claims: claims, Hash: ObjectHash(octets)}
}

// VerifyCheckpoint verifies a presented epoch checkpoint under the pinned issuer key. It does not read `encoding`.
func VerifyCheckpoint(presented any, pinPem string) Result {
	p, ok := presented.(map[string]any)
	if !ok {
		return Result{Reason: "presented-object-malformed"}
	}
	octets, err := HexBytes(p["coseHex"])
	if err != nil {
		return Result{Reason: reason(err)}
	}
	msg, err := ParseClassic(octets)
	if err != nil {
		return Result{Reason: reason(err)}
	}
	if !VerifySign1(msg, pinPem, ctyCheckpoint) {
		return Result{Reason: "signature"}
	}
	claims, err := DecodeCheckpointClaims(msg.Payload)
	if err != nil {
		return Result{Reason: reason(err)}
	}
	if !SameJSON(p["claims"], claims) {
		return Result{Reason: "claims-differ"}
	}
	return Result{OK: true, Claims: claims, Hash: ObjectHash(octets)}
}
