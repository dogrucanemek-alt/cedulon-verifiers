package cedulon

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
)

func parseSign1Open(octets []byte) (*Sign1, Map, error) {
	outer, err := Decode(octets)
	if err != nil {
		return nil, nil, err
	}
	arr, ok := outer.([]any)
	if !ok || len(arr) != 4 {
		return nil, nil, Refusal("cose-sign1-length")
	}
	protected, ok1 := arr[0].([]byte)
	unprot, okU := arr[1].(Map)
	payload, ok2 := arr[2].([]byte)
	sig, ok3 := arr[3].([]byte)
	if !ok1 || !okU || !ok2 || !ok3 {
		return nil, nil, Refusal("cose-sign1-types")
	}
	h, err := Decode(protected)
	if err != nil {
		return nil, nil, err
	}
	header, ok := h.(Map)
	if !ok {
		return nil, nil, Refusal("cose-protected-header")
	}
	return &Sign1{protected, header, payload, sig}, unprot, nil
}

func reissuedSign1(protected, payload, sig []byte) []byte {
	out := append([]byte{0x84}, Encode(protected)...)
	out = append(out, 0xa0)
	out = append(out, Encode(payload)...)
	return append(out, Encode(sig)...)
}

func classifyBlinded(octets []byte) (string, []byte) {
	msg, unprot, err := parseSign1Open(octets)
	if err != nil {
		return "other", nil
	}
	typ, _ := msg.Header.Get(hdrTyp)
	cty, _ := msg.Header.Get(int64(3))
	if typ == kbtTyp && cty == ctyKBT {
		kcwt, ok := msg.Header.Get(hdrKcwt)
		arr, isArr := kcwt.([]any)
		if !ok || !isArr || len(arr) != 4 {
			return "other", nil
		}
		b0, ok0 := arr[0].([]byte)
		b2, ok2 := arr[2].([]byte)
		b3, ok3 := arr[3].([]byte)
		if !ok0 || !ok2 || !ok3 {
			return "other", nil
		}
		return "presentation", reissuedSign1(b0, b2, b3)
	}
	if typ == sdCwtTyp || cty == ctyBlinded {
		if len(unprot) == 0 {
			return "issued", octets
		}
		return "issued", reissuedSign1(msg.Protected, msg.Payload, msg.Signature)
	}
	return "other", nil
}

func verifyHybridHolder(evidence map[string]any, pins []fullPin, aud string) HybridResult {
	receipt, ok := asMap(evidence["receipt"])
	if !ok {
		return fail("pq-suite-mismatch", "presented-object")
	}
	holderValue, stop := holderField(receipt)
	if stop != nil {
		return *stop
	}
	verdict, _ := verifyEnvelope(evidence, pins, ctyBlinded, blindedClaims)
	if !verdict.OK {
		return verdict
	}
	coseHex, ok := receipt["coseHex"].(string)
	if !ok {
		return fail("pq-suite-mismatch", "classic-hex")
	}
	raw, detail := takeHex(coseHex, "classic-hex-too-long")
	if detail != "" {
		return fail("pq-suite-mismatch", "classic-hex")
	}
	if kind, _ := classifyBlinded(raw); kind != "presentation" {
		return fail("pq-suite-mismatch", "missing-kbt")
	}
	if aud == "" {
		return fail("pq-suite-mismatch", "kbt-aud")
	}
	payload, code := verifyPresentation(raw, aud, pins)
	if code != "" {
		return fail("pq-suite-mismatch", code)
	}
	confirmation, present := payload.Get(int64(-71101))
	if !present {
		return fail("pq-signature-missing", "legacy-object")
	}
	rawKey, ok := holderRaw(confirmation)
	if !ok {
		return fail("pq-suite-mismatch", "holder-key")
	}
	return verifyHolderHalf(raw, holderValue, rawKey)
}

func holderField(receipt map[string]any) (any, *HybridResult) {
	value, present := receipt["holderPqCoseHex"]
	if !present || value == nil || value == "" {
		return value, nil
	}
	text, ok := value.(string)
	if !ok {
		r := fail("pq-signature-bad", "pq-hex-type")
		return nil, &r
	}
	if utf16Units(text) > hexMax {
		r := fail("pq-signature-bad", "pq-hex-too-long")
		return nil, &r
	}
	return text, nil
}

func blindedClaims(payload []byte, _ map[string]any) *HybridResult {
	decoded, err := decodeLoose(payload)
	m, ok := decoded.(Map)
	if err != nil || !ok {
		r := fail("pq-suite-mismatch", "payload")
		return &r
	}
	cnf, present := m.Get(int64(8))
	if _, isMap := cnf.(Map); !present || !isMap {
		r := fail("pq-suite-mismatch", "cnf")
		return &r
	}
	iss, ok1 := m.Get(int64(1))
	sub, ok2 := m.Get(int64(2))
	if _, is := iss.(string); !ok1 || !is {
		r := fail("pq-suite-mismatch", "iss")
		return &r
	}
	if _, is := sub.(string); !ok2 || !is {
		r := fail("pq-suite-mismatch", "iss")
		return &r
	}
	return nil
}

func holderRaw(value any) ([]byte, bool) {
	m, ok := value.(Map)
	if !ok || len(m) != 1 {
		return nil, false
	}
	key, ok := m.Get(int64(1))
	km, isMap := key.(Map)
	if !ok || !isMap || len(km) != 3 {
		return nil, false
	}
	if kty, _ := km.Get(int64(1)); kty != int64(7) {
		return nil, false
	}
	if alg, _ := km.Get(int64(3)); alg != int64(-50) {
		return nil, false
	}
	pub, ok := km.Get(int64(-1))
	raw, isBytes := pub.([]byte)
	if !ok || !isBytes || len(raw) != 2592 {
		return nil, false
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw); err != nil {
		return nil, false
	}
	return raw, true
}

func verifyHolderHalf(kbt []byte, hexValue any, rawKey []byte) HybridResult {
	if hexValue == nil || hexValue == "" {
		return fail("pq-signature-missing", "pq-absent")
	}
	text, ok := hexValue.(string)
	if !ok {
		return fail("pq-signature-bad", "pq-hex-type")
	}
	if utf16Units(text) > hexMax {
		return fail("pq-signature-bad", "pq-hex-too-long")
	}
	classic, _, err := parseSign1Open(kbt)
	if err != nil {
		return fail("pq-suite-mismatch", coseDetail(err))
	}
	pqRaw, detail := takeHex(text, "pq-hex-too-long")
	if detail != "" {
		return fail("pq-signature-bad", detail)
	}
	pq, err := ParseSign1(pqRaw)
	if err != nil {
		return fail("pq-signature-bad", coseDetail(err))
	}
	if problem := profileProblem(classic.Header, pq.Header, classic.Payload, pq.Payload, kbt, ctyKBT, true); problem != "" {
		return fail("pq-suite-mismatch", problem)
	}
	kid, ok := pq.Header.Get(int64(4))
	kidB, isBytes := kid.([]byte)
	der := append(append([]byte{}, mldsa87Prefix...), rawKey...)
	if !ok || !isBytes || !bytes.Equal(kidB, kidOf(der)) {
		return fail("issuer-key-mismatch", "kid")
	}
	if len(pq.Signature) != mldsa.MLDSA87SignatureSize {
		return fail("pq-signature-bad", "pq-signature-length")
	}
	if !pqVerify(der, sigStructure(pq.Protected, pq.Payload), pq.Signature) {
		return fail("pq-signature-bad", "pq-verify")
	}
	return HybridResult{OK: true}
}

func verifyPresentation(presentation []byte, aud string, pins []fullPin) (Map, string) {
	if kind, _ := classifyBlinded(presentation); kind != "presentation" {
		return nil, "missing-kbt"
	}
	outer, _, err := parseSign1Open(presentation)
	if err != nil {
		return nil, "missing-kbt"
	}
	kcwt, ok := outer.Header.Get(hdrKcwt)
	arr, isArr := kcwt.([]any)
	if !ok || !isArr || len(arr) != 4 {
		return nil, "missing-kbt"
	}
	protected, ok0 := arr[0].([]byte)
	unprot, ok1 := arr[1].(Map)
	payloadBytes, ok2 := arr[2].([]byte)
	sig, ok3 := arr[3].([]byte)
	if !ok0 || !ok1 || !ok2 || !ok3 {
		return nil, "missing-kbt"
	}
	issued := reissuedSign1(protected, payloadBytes, sig)
	var pin *fullPin
	for i := range pins {
		if coseEd(issued, pins[i].ed, ctyBlinded) {
			chosen := pins[i]
			pin = &chosen
			break
		}
	}
	if pin == nil {
		return nil, "issuer-signature"
	}
	decoded, err := decodeLoose(payloadBytes)
	payload, isMap := decoded.(Map)
	if err != nil || !isMap {
		return nil, "issuer-signature"
	}
	innerDecoded, err := Decode(protected)
	inner, isInner := innerDecoded.(Map)
	if err != nil || !isInner {
		return nil, "issuer-signature"
	}
	if typ, _ := inner.Get(hdrTyp); typ != sdCwtTyp {
		return nil, "issuer-signature"
	}
	if sd, _ := inner.Get(hdrSDAlg); sd != sdAlgSHA256 {
		return nil, "issuer-signature"
	}
	if cty, _ := inner.Get(int64(3)); cty != ctyBlinded {
		return nil, "issuer-signature"
	}
	if sub, ok := payload.Get(int64(2)); !ok || !isText(sub) {
		return nil, "issuer-signature"
	}
	if !issuerBound(payload, pin.ed) {
		return nil, "issuer-signature"
	}
	audValue, audPresent := payload.Get(int64(3))
	if !audienceAdmits(audValue, audPresent, aud) {
		return nil, "kbt-aud"
	}
	kbtDecoded, err := decodeLoose(outer.Payload)
	kbt, isKBT := kbtDecoded.(Map)
	if err != nil || !isKBT {
		return nil, "kbt-claims"
	}
	if _, present := kbt.Get(int64(1)); present {
		return nil, "kbt-claims"
	}
	if _, present := kbt.Get(int64(2)); present {
		return nil, "kbt-claims"
	}
	if got, _ := kbt.Get(int64(3)); got != aud {
		return nil, "kbt-aud"
	}
	_, hasIat := kbt.Get(int64(6))
	_, hasCti := kbt.Get(int64(7))
	if hasIat == hasCti {
		return nil, "kbt-time"
	}
	if hasIat {
		iat, _ := kbt.Get(int64(6))
		if !isUintClaim(iat) {
			return nil, "kbt-time"
		}
	}
	if hasCti {
		cti, _ := kbt.Get(int64(7))
		if _, ok := cti.([]byte); !ok {
			return nil, "kbt-time"
		}
	}
	holderDER, ok := boundHolder(payload)
	if !ok || !coseEdOpen(presentation, holderDER, ctyKBT) {
		return nil, "kbt-cnf"
	}
	digests, ok := payload.Get(cborSimple(59))
	list, isList := digests.([]any)
	if !ok || !isList {
		return nil, "issuer-signature"
	}
	for _, item := range list {
		b, is := item.([]byte)
		if !is || len(b) != 32 {
			return nil, "issuer-signature"
		}
	}
	revealed := map[int64]any{}
	if sd, present := unprot.Get(hdrSDClaims); present {
		items, isItems := sd.([]any)
		if !isItems || len(items) == 0 {
			return nil, "sd-claims-empty"
		}
		seenDigest := map[string]bool{}
		seenKey := map[int64]bool{}
		for _, item := range items {
			innerBytes, isBytes := item.([]byte)
			if !isBytes {
				return nil, "disclosure-digest-mismatch"
			}
			sum := sha256.Sum256(Encode(innerBytes))
			key := hex.EncodeToString(sum[:])
			if seenDigest[key] {
				return nil, "duplicate-disclosure"
			}
			seenDigest[key] = true
			decodedItem, err := decodeLoose(innerBytes)
			if err != nil {
				return nil, "disclosure-digest-mismatch"
			}
			parts, isParts := decodedItem.([]any)
			if !isParts || len(parts) < 1 {
				return nil, "disclosure-digest-mismatch"
			}
			salt, isSalt := parts[0].([]byte)
			if !isSalt || len(salt) != 16 {
				return nil, "disclosure-digest-mismatch"
			}
			if len(parts) == 1 {
				if !digestListed(list, sum[:]) {
					return nil, "disclosure-digest-mismatch"
				}
				continue
			}
			if len(parts) != 3 {
				return nil, "disclosure-digest-mismatch"
			}
			label, isLabel := parts[2].(int64)
			if !isLabel || !redactableLabel(label) {
				return nil, "disclosure-digest-mismatch"
			}
			if _, clear := payload.Get(label); clear {
				return nil, "disclosure-structural"
			}
			if seenKey[label] {
				return nil, "duplicate-disclosure"
			}
			seenKey[label] = true
			if !digestListed(list, sum[:]) {
				return nil, "disclosure-digest-mismatch"
			}
			revealed[label] = parts[1]
		}
	}
	policy, okP := textOrNull(payload, -70005)
	manifest, okM := textOrNull(payload, -70006)
	nonce, okN := textOrNull(payload, -70010)
	prev, okPrev := textOrNull(payload, -70011)
	outcome, okO := textOrNull(payload, -70012)
	noManifest, hasFlag := payload.Get(int64(-70007))
	timestamp, hasTS := payload.Get(int64(-70009))
	flag, isFlag := noManifest.(bool)
	if !okP || !okM || !okN || !okPrev || !okO || !hasFlag || !isFlag || !hasTS || !isNumber(timestamp) {
		return nil, "issuer-signature"
	}
	policyText, _ := policy.(string)
	nonceText, _ := nonce.(string)
	outcomeText, _ := outcome.(string)
	if policyText == "" || nonceText == "" || (outcomeText != "settled" && outcomeText != "aborted") {
		return nil, "issuer-signature"
	}
	if _, is := manifest.(string); manifest != nil && !is {
		return nil, "issuer-signature"
	}
	if _, is := prev.(string); prev != nil && !is {
		return nil, "issuer-signature"
	}
	amount := ""
	amountSet := false
	x402Nil := false
	x402Set := false
	for _, item := range []struct {
		label int64
		ref   bool
	}{
		{-70001, false}, {-70002, false}, {-70003, false}, {-70004, false}, {-70008, true},
	} {
		value, disclosed := revealed[item.label]
		if !disclosed {
			clear, present := payload.Get(item.label)
			if !present {
				continue
			}
			value = clear
		}
		if item.ref {
			if value != nil {
				if _, ok := value.(string); !ok {
					return nil, "disclosure-digest-mismatch"
				}
			} else {
				x402Nil = true
			}
			x402Set = true
			continue
		}
		text, ok := value.(string)
		if !ok {
			return nil, "disclosure-digest-mismatch"
		}
		if item.label == -70003 {
			amount = text
			amountSet = true
		}
	}
	if !isUintClaim(timestamp) || len(nonceText) < 16 {
		return nil, "issuer-signature"
	}
	manifestNil := manifest == nil
	if flag != manifestNil {
		return nil, "issuer-signature"
	}
	if !hashRE.MatchString(policyText) {
		return nil, "issuer-signature"
	}
	if s, is := manifest.(string); is && !hashRE.MatchString(s) {
		return nil, "issuer-signature"
	}
	if s, is := prev.(string); is && !hashRE.MatchString(s) {
		return nil, "issuer-signature"
	}
	if amountSet && !amountRE.MatchString(amount) {
		return nil, "issuer-signature"
	}
	if outcomeText == "settled" && x402Set && x402Nil {
		return nil, "issuer-signature"
	}
	return payload, ""
}

func isText(v any) bool {
	_, ok := v.(string)
	return ok
}

func isUintClaim(v any) bool {
	n, ok := v.(int64)
	return ok && n >= 0 && n <= maxSafe
}

func textOrNull(m Map, label int64) (any, bool) {
	v, present := m.Get(label)
	if !present {
		return nil, false
	}
	if v == nil {
		return nil, true
	}
	if _, ok := v.(string); ok {
		return v, true
	}
	return nil, false
}

func issuerBound(payload Map, der []byte) bool {
	iss, ok := payload.Get(int64(1))
	text, is := iss.(string)
	if !ok || !is {
		return false
	}
	sum := sha256.Sum256(der)
	return text == "cedulon:issuer:"+hex.EncodeToString(sum[:])
}

func boundHolder(payload Map) ([]byte, bool) {
	sub, ok := payload.Get(int64(2))
	text, is := sub.(string)
	if !ok || !is {
		return nil, false
	}
	cnf, ok := payload.Get(int64(8))
	cm, isMap := cnf.(Map)
	if !ok || !isMap {
		return nil, false
	}
	key, ok := cm.Get(int64(1))
	der, ok := coseKeyDER(key)
	if !ok {
		return nil, false
	}
	sum := sha256.Sum256(der)
	if text != "cedulon:holder:"+hex.EncodeToString(sum[:]) {
		return nil, false
	}
	return der, true
}

func coseKeyDER(key any) ([]byte, bool) {
	m, ok := key.(Map)
	if !ok {
		return nil, false
	}
	if kty, _ := m.Get(int64(1)); kty != int64(1) {
		return nil, false
	}
	if crv, _ := m.Get(int64(-1)); crv != int64(6) {
		return nil, false
	}
	raw, ok := m.Get(int64(-2))
	b, is := raw.([]byte)
	if !ok || !is || len(b) != 32 {
		return nil, false
	}
	der := append(append([]byte{}, ed25519Prefix...), b...)
	if !canonicalSPKI(der, false) {
		return nil, false
	}
	return der, true
}

func coseEd(octets, der []byte, contentType string) bool {
	msg, err := ParseSign1(octets)
	if err != nil {
		return false
	}
	if cty, _ := msg.Header.Get(int64(3)); cty != contentType {
		return false
	}
	if alg, _ := msg.Header.Get(int64(1)); alg != int64(-19) {
		return false
	}
	return edVerify(der, sigStructure(msg.Protected, msg.Payload), msg.Signature)
}

func coseEdOpen(octets, der []byte, contentType string) bool {
	msg, _, err := parseSign1Open(octets)
	if err != nil {
		return false
	}
	if cty, _ := msg.Header.Get(int64(3)); cty != contentType {
		return false
	}
	if alg, _ := msg.Header.Get(int64(1)); alg != int64(-19) {
		return false
	}
	return edVerify(der, sigStructure(msg.Protected, msg.Payload), msg.Signature)
}

func audienceAdmits(v any, present bool, expected string) bool {
	if !present {
		return true
	}
	if s, ok := v.(string); ok {
		return s == expected
	}
	list, ok := v.([]any)
	if !ok {
		return false
	}
	found := false
	for _, item := range list {
		s, is := item.(string)
		if !is {
			return false
		}
		if s == expected {
			found = true
		}
	}
	return found
}

func digestListed(list []any, hash []byte) bool {
	for _, item := range list {
		b, ok := item.([]byte)
		if ok && bytes.Equal(b, hash) {
			return true
		}
	}
	return false
}

func redactableLabel(label int64) bool {
	switch label {
	case -70001, -70002, -70003, -70004, -70008:
		return true
	default:
		return false
	}
}
