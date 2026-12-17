# cedulon (Go)

An independent verifier for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. It is written from the posted IETF drafts `draft-dogru-cedulon-core-08`, `draft-dogru-cedulon-checkpoint-02` and `draft-dogru-cedulon-pq-hybrid-01`, uses the Go standard library only, and has no runtime dependency on the reference implementation.

```
go get github.com/dogrucanemek-alt/cedulon-verifiers/go
```

It needs Go 1.27 or later, for `crypto/mldsa`.

```go
import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	cedulon "github.com/dogrucanemek-alt/cedulon-verifiers/go"
)

func check(receiptJSON []byte, issuerPinPEM string) (bool, string, error) {
	dec := json.NewDecoder(bytes.NewReader(receiptJSON))
	dec.UseNumber()
	var presented any
	if err := dec.Decode(&presented); err != nil {
		return false, "", err
	}
	if _, err := dec.Token(); err != io.EOF {
		return false, "", errors.New("unexpected content after the first JSON value")
	}
	result := cedulon.VerifyReceipt(presented, issuerPinPEM)
	return result.OK, result.Reason, nil
}
```

`VerifyCheckpoint` checks an epoch checkpoint the same way, and `VerifyHybridReceipt` checks hybrid receipt evidence against the configured `HybridPair` values; a refused result carries a `Code` and a `Detail` naming the refusal. The pair list is checked as a whole before the evidence is read: 1 to 32 well-formed entries, or `hybrid-pin-invalid`. `VerifyHybridReceiptJSON` takes the list as decoded JSON and also checks the shape of each entry.

`Verify` checks an erasure record. Pass the record, the issuer pins (one PEM string or a list of strings) and the hybrid policy object (`mode`, `issuerId`, `receiptPairs`, `checkpointPairs`). Decode all three with `UseNumber()`. `ErasureResult.OK` is true when the record is accepted. `Code` is empty then, and on a refusal it is the refusal name. There is no detail.

```go
result := cedulon.Verify(record, issuerPins, hybridPolicy)
```

`OpenSealedDisclosure` opens the sealed objects of a disclosure record. It verifies the record first and opens each object under the pair that verification selected. The objects may come in any order: each is matched to the receipt its protected `receiptHash` names, and `ReceiptHashes` and `Plaintexts` follow the order of the record's receipt hashes. A receipt hash the record does not list, one named by two objects, a listed receipt without its object, or a presentation inside that is not the named receipt is `disclosure-receipt-set`. Each object is its own HPKE context: `hpke.NewRecipient`, then `Recipient.Open`, using `crypto/hpke` in Go 1.27 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM). A two-element plaintext is accepted when its PQ half is present, the SHA-256 of the issued SD-CWT is that receipt hash, and the issued SD-CWT and that PQ half pass the same issuer checks as a compact triple: the issued header's profile and key lookup, the Ed25519 signature, and the PQ half's header, pair binding and ML-DSA-87 signature. A profile or pair fault is `pq-suite-mismatch`. A kid that is not the issuer key verification selected is `issuer-key-mismatch`. A bad Ed25519 signature is `classic-signature-bad`. A bad ML-DSA-87 signature is `pq-signature-bad`. The presentation's other signatures and claims are not checked. A two-element plaintext whose issued payload names claim -71101 is `pq-signature-missing`. A three-element plaintext is `[presentation, detachedIssuerHalf, holderPqHalf]`. The issuer half's payload is the CBOR simple null. The verifier restores it from the issued SD-CWT in the presentation's protected `kcwt` and runs those same issuer checks, then checks the holder half under the ML-DSA-87 key claim -71101 of the issued payload names. A detached issuer half whose payload is not null is `disclosure-encoding`. The pad is computed from the stored lengths. Pass the opening, the disclosure, the policy, the pins, the held receipt hashes, the KEM statement hash, the recipient private key and the sealed objects. Decode the JSON values with `UseNumber()`.

`VerifyHybridRecord` checks one case of `vectors/hybrid-records-v1.json`. The kind is `dispute-opening`, `recipient-retention`, `rail-extract`, `effect-extract`, `manifest`, `decision-record`, `inclusion`, `countersign`, `blinded-holder` or `dispute`. Pass the evidence, the caller and the named `HybridPair` values from a file decoded with `DecodeOrdered`, which keeps numbers as `json.Number` and keeps the member order of every object nested inside the one it returns (that root comes back as a plain `map`): the first unknown member of an effect extract is named in that order, as the reference's `Object.keys` names it, and a plain `map` has no order. A dispute sets `HasReport` and returns `OK`, `Guarantee`, `Refused` when set, `Findings` and `Warnings`. Every other kind returns `Result`: `OK`, and on a refusal `Code` and `Detail`, including an empty detail.

Decode the presented file with `UseNumber()`: without it, a number too large for a `float64` is an error, and a file the drafts admit can hold one. Check that only whitespace follows the first value. Before decoding, apply the file rules of pq-hybrid-01: one JSON text, at most 262144 bytes, UTF-8 without a byte order mark, and values nested at most 64 levels deep. Treat a file that does not decode as refused.

The package is tested against the shared vectors in [cedulon-verifiers](https://github.com/dogrucanemek-alt/cedulon-verifiers), where the Python, Rust and Java verifiers run the same cases; the Python verifier does not open sealed disclosures, so the sealed vectors run in Go, Rust and Java.

License: Apache-2.0.
