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

Decode the presented file with `UseNumber()`: without it, a number too large for a `float64` is an error, and a file the drafts admit can hold one. Check that only whitespace follows the first value. Before decoding, apply the file rules of pq-hybrid-01: one JSON text, at most 262144 bytes, UTF-8 without a byte order mark, and values nested at most 64 levels deep. Treat a file that does not decode as refused.

The package is tested against the shared vectors in [cedulon-verifiers](https://github.com/dogrucanemek-alt/cedulon-verifiers), where the Python, Rust and Java verifiers run the same cases.

License: Apache-2.0.
