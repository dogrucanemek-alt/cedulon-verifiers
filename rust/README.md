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

`sealed::open_sealed_disclosure` opens the sealed objects of a disclosure record. Verify the record first with `dispute::verify_disclosure_with_pair`: only a successful verification returns the `DisclosureFacts` it takes, so the objects are opened against the recipient, record hash, receipt hashes and pair the record signs. The objects may come in any order: each is matched to the receipt its protected `receiptHash` names, and the plaintexts follow the order of the record's receipt hashes. Each object is its own HPKE context, opened with `hpke` 0.15.3 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM). A plaintext is `[presentation, pqHalf]` or the compact triple `[presentation, detachedIssuerHalf, holderPqHalf]`. Both forms run one issuer check: the issued header's profile and key lookup, the Ed25519 signature, and the ML-DSA-87 half's header, pair binding and signature. The compact form restores the issuer half's null payload from the issued SD-CWT and checks the holder half under the ML-DSA-87 key claim -71101 names. A two-element plaintext whose issued payload names that claim is `pq-signature-missing`. Pass the facts, the KEM statement hash in lowercase hex, the 32-octet recipient private key and the sealed objects as a JSON array. A refused `Opened` carries the code and, when one object is refused, that object's index.

```rust
use cedulon_verify::dispute::verify_disclosure_with_pair;
use cedulon_verify::sealed::open_sealed_disclosure;
use serde_json::Value;

fn open_sealed(
    record: &Value,
    opening: &Value,
    policy: &Value,
    pins: &Value,
    held: &Value,
    kem_statement_hash: &str,
    private_key: &[u8],
    sealed: &Value,
) -> Result<Vec<Vec<u8>>, String> {
    let facts = verify_disclosure_with_pair(record, opening, policy, pins, held)?;
    let opened = open_sealed_disclosure(&facts, kem_statement_hash, private_key, sealed);
    if opened.ok { Ok(opened.plaintexts) } else { Err(opened.code.unwrap_or_default()) }
}
```

`hybrid_records::verify_hybrid_record` checks one case of `vectors/hybrid-records-v1.json`. The kind is `dispute-opening`, `recipient-retention`, `rail-extract`, `effect-extract`, `manifest`, `decision-record`, `inclusion`, `countersign`, `blinded-holder` or `dispute`. Pass the evidence, the caller and the named `HybridPair` values. A dispute sets `report`. Every other kind returns `result`: `ok`, and on a refusal `code` and `detail`, including an empty detail.

The crate enables the `arbitrary_precision` feature of `serde_json`, to defer the binary64 conversion of a JSON number until it is compared. Exponent notation may be normalized during parsing. Cargo may unify this feature with other normal dependencies that use the same resolved version of `serde_json`.

Before parsing, apply the file rules of pq-hybrid-01: one JSON text, at most 262144 bytes, UTF-8 without a byte order mark, and values nested at most 64 levels deep. Treat a file that does not parse as refused.

The crate is tested against the shared vectors in [cedulon-verifiers](https://github.com/dogrucanemek-alt/cedulon-verifiers), where the Python, Go and Java verifiers run the same cases; the Python verifier does not open sealed disclosures, so the sealed vectors run in Go, Rust and Java.

License: Apache-2.0.
