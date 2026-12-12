# cedulon-verifiers

Independent verifiers for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. Both verifiers implement the posted IETF drafts independently and have no runtime dependency on the reference implementation:

- `draft-dogru-cedulon-core-08`: spend receipts
- `draft-dogru-cedulon-checkpoint-02`: epoch checkpoints
- `draft-dogru-cedulon-pq-hybrid-01`: Ed25519 and ML-DSA-87 hybrid signatures, for spend receipts

There are two verifiers:

- `python/`: Python, using `cryptography` for Ed25519 and ML-DSA-87.
- `go/`: Go standard library only (`crypto/ed25519`, `crypto/mldsa`).

## Shared vectors

`vectors/` holds 118 cases: 46 receipts, 44 checkpoints and 28 hybrid-signed receipts. The scripts in this repository generate the cases using `@cedulon/receipts`, `@cedulon/checkpoint` and `@cedulon/cose` at 0.21.1 and record the reference implementation's verdict for each case: accept or refuse.

To regenerate them, run `npm ci` and `npm run generate` in `vectors/`. Regeneration requires Node.js with ML-DSA support (tested with Node.js 24.22.3). Hybrid signature bytes change on regeneration, but the verdicts remain the same.

Both verifiers must reach the reference verdict on every case, except the known splits below.

## Known splits

In four checkpoint cases, the drafts above and the reference disagree. The reference knows the checkpoint labels -70108 to -70110 (`retentionUntilMs`, `disputePeriodMs`, `countAudience`). None of the three drafts listed above defines these labels, and checkpoint-02 says a further signed label is ignored. The verifiers follow the drafts.

- `optional-retention`
- `optional-audience-public`
- `optional-audience-unknown-unpresented`
- `optional-retention-unpresented`

The tests require each recorded split to remain a disagreement. To check a newer reference release, update the dependency pins, lockfile and recorded version strings, then regenerate the vectors and rerun both test suites.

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

## License

Apache License 2.0. See `LICENSE`.
