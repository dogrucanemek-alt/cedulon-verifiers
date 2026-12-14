# cedulon-verify

An independent verifier for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. It is written from the posted IETF drafts `draft-dogru-cedulon-core-08`, `draft-dogru-cedulon-checkpoint-02` and `draft-dogru-cedulon-pq-hybrid-01`, and has no runtime dependency on the reference implementation.

```rust
use cedulon_verify::verify_receipt;

fn check(receipt_json: &str, issuer_pin_pem: &str) -> Result<(), String> {
    let presented: serde_json::Value = serde_json::from_str(receipt_json).map_err(|e| e.to_string())?;
    let result = verify_receipt(&presented, issuer_pin_pem);
    if result.ok { Ok(()) } else { Err(result.reason) }
}
```

`verify_checkpoint` checks an epoch checkpoint the same way, and `verify_hybrid_receipt` checks hybrid receipt evidence against the configured Ed25519 and ML-DSA-87 key pairs. The pair list is checked as a whole before the evidence is read: 1 to 32 well-formed entries, or `hybrid-pin-invalid`. `verify_hybrid_receipt_json` takes the list as JSON and also checks the shape of each entry.

`erasure::verify` checks an erasure record. Pass the record, the issuer pins (one PEM string or a list of them) and the hybrid policy object (`mode`, `issuerId`, `receiptPairs`, `checkpointPairs`). `Ok(())` accepts. `Err` is the refusal code. There is no detail.

```rust
use cedulon_verify::erasure::verify;

fn check_erasure(
    record: &serde_json::Value,
    pins: &serde_json::Value,
    policy: &serde_json::Value,
) -> Result<(), String> {
    verify(record, pins, policy)
}
```

The crate enables the `arbitrary_precision` feature of `serde_json`, to defer the binary64 conversion of a JSON number until it is compared. Exponent notation may be normalized during parsing. Cargo may unify this feature with other normal dependencies that use the same resolved version of `serde_json`.

Before parsing, apply the file rules of pq-hybrid-01: one JSON text, at most 262144 bytes, UTF-8 without a byte order mark, and values nested at most 64 levels deep. Treat a file that does not parse as refused.

The crate is tested against the shared vectors in [cedulon-verifiers](https://github.com/dogrucanemek-alt/cedulon-verifiers), where the Python, Go and Java verifiers run the same cases.

License: Apache-2.0.
