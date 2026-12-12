# cedulon-verifiers

Independent verifiers for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. All three verifiers implement the posted IETF drafts independently and have no runtime dependency on the reference implementation:

- `draft-dogru-cedulon-core-08`: spend receipts
- `draft-dogru-cedulon-checkpoint-02`: epoch checkpoints
- `draft-dogru-cedulon-pq-hybrid-01`: Ed25519 and ML-DSA-87 hybrid signatures, for spend receipts

There are three verifiers:

- `python/`: Python, using `cryptography` for Ed25519 and ML-DSA-87.
- `go/`: Go standard library only (`crypto/ed25519`, `crypto/mldsa`).
- `rust/`: Rust, using `ed25519-dalek` for Ed25519 and `ml-dsa` for ML-DSA-87.

## Shared vectors

`vectors/` holds 138 cases: 51 receipts, 44 checkpoints and 43 hybrid-signed receipts. The scripts in this repository generate the cases using `@cedulon/receipts`, `@cedulon/checkpoint` and `@cedulon/cose` at 0.21.1 and record the reference implementation's verdict for each case: accept or refuse.

Some cases write a JSON number in another form, such as `1e0` or `1700000000000.0`. A number is the value of its token, so these compare equal to `1` and `1700000000000`, and a token whose value is not finite is refused. Some hybrid cases carry their own `policy`, which replaces the file's policy for that case; they present the configured ML-DSA-87 public value in other textual forms.

To regenerate them, run `npm ci` and `npm run generate` in `vectors/`. Regeneration requires Node.js with ML-DSA support (tested with Node.js 24.22.3). Hybrid signature bytes change on regeneration, but the verdicts remain the same.

All three verifiers must reach the reference verdict on every case, except the known splits below.

## Known splits

In four checkpoint cases, the drafts above and the reference disagree. The reference knows the checkpoint labels -70108 to -70110 (`retentionUntilMs`, `disputePeriodMs`, `countAudience`). None of the three drafts listed above defines these labels, and checkpoint-02 says a further signed label is ignored. The verifiers follow the drafts.

- `optional-retention`
- `optional-audience-public`
- `optional-audience-unknown-unpresented`
- `optional-retention-unpresented`

The tests require each recorded split to remain a disagreement. To check a newer reference release, update the dependency pins, lockfile and recorded version strings, then regenerate the vectors and rerun the three test suites.

## Running the tests

Python 3.12, in a virtual environment:

```
cd python
python -m pip install "cryptography>=48" "pytest>=7"
python -m pytest -o pythonpath=src
```

Go 1.27:

```
cd go
go test ./...
```

When decoding presented JSON into `any`, use `json.Decoder.UseNumber()` before calling the Go verifier.

Rust 1.89 or later:

```
cd rust
cargo test
```

## License

Apache License 2.0. See `LICENSE`.
