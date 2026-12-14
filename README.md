# cedulon-verifiers

Independent verifiers for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. All four verifiers implement the posted IETF drafts independently and have no runtime dependency on the reference implementation:

- `draft-dogru-cedulon-core-08`: spend receipts
- `draft-dogru-cedulon-checkpoint-02`: epoch checkpoints
- `draft-dogru-cedulon-pq-hybrid-01`: Ed25519 and ML-DSA-87 hybrid signatures, for spend receipts

Each verifier also checks an erasure record: a hybrid COSE_Sign1 whose content type is `application/cedulon-erasure-record`. Those cases live in `vectors/erasure-v1.json`.

There are four verifiers:

- `python/`: Python, using `cryptography` for Ed25519 and ML-DSA-87.
- `go/`: Go standard library only (`crypto/ed25519`, `crypto/mldsa`).
- `rust/`: Rust, using `ed25519-dalek` for Ed25519 and `ml-dsa` for ML-DSA-87.
- `java/`: Java, using Bouncy Castle for Ed25519 and ML-DSA-87 and Jackson for JSON.

## Packages

| Language | Package | Install |
|---|---|---|
| Python | [`cedulon-verify`](https://pypi.org/project/cedulon-verify/) on PyPI | `pip install cedulon-verify` |
| Go | [`github.com/dogrucanemek-alt/cedulon-verifiers/go`](https://pkg.go.dev/github.com/dogrucanemek-alt/cedulon-verifiers/go) | `go get github.com/dogrucanemek-alt/cedulon-verifiers/go` |
| Rust | [`cedulon-verify`](https://crates.io/crates/cedulon-verify) on crates.io | `cargo add cedulon-verify` |
| Java | [`io.github.dogrucanemek-alt:cedulon-verify`](https://central.sonatype.com/artifact/io.github.dogrucanemek-alt/cedulon-verify) on Maven Central | the dependency in `java/README.md` |

The README in each verifier's folder shows how to call it.

The erasure record check is in this repository and not yet in the published packages above.

## Shared vectors

`vectors/` holds 574 verification cases (155 receipts, 133 checkpoints, 211 hybrid-signed receipts and 75 erasure records) and 102 decoder cases in `cbor-v1.json`. The receipt, checkpoint and hybrid scripts generate their cases using `@cedulon/receipts`, `@cedulon/checkpoint` and `@cedulon/cose` at 0.21.1 and record the reference implementation's verdict for each case: accept or refuse. For a refused hybrid case they also record the reference's code and detail, for a refused decoder case the name the reference decoder gives, and for an accepted receipt the grammar findings the reference's claim checks give (`malformed-amount` and the malformed hash findings). The Python and Go verifiers report those findings and are compared on them; the Rust and Java verifiers do not report findings.

`vectors/erasure-v1.json` holds the 75 erasure records. `generate-erasure.mjs` generates them from the published `@cedulon/cose`, `@cedulon/core` and `@cedulon/receipts` at 0.23.0. That install lives in `vectors/erasure-0230`, with its own lockfile, so the receipt, checkpoint and hybrid scripts keep `@cedulon/receipts`, `@cedulon/checkpoint` and `@cedulon/cose` at 0.21.1. Each erasure case records the reference verdict and, when the reference refuses, its code. ML-DSA-87 signing is hedged, so regenerating that file changes signature bytes but not the case ids or the verdicts. A refused erasure case has no detail: the verifiers return the code only. `vectors/SHA256SUMS` is the SHA-256 of every vector file: lowercase hex, two spaces, the file name, one file per line. The sum file itself is not listed. `vectors/erasure-verdicts.json` records each erasure case's id and verdict, and the code of each refusal; regeneration must keep them. `npm test` in `vectors/` checks the sums, the published package pins of the erasure records, and those verdicts. The vector files are stored byte for byte (`.gitattributes`), so the sums hold on every platform.

Some cases write a JSON number in another form, such as `1e0` or `1700000000000.0`. A number is the value of its token, so these compare equal to `1` and `1700000000000`. A non-finite number used as a version or a claim is refused. The integers of a signed payload must lie between -(2^53-1) and 2^53-1; four receipt cases cover both ends of that range and the integer just outside each end. One receipt case holds a 4301-digit integer in a member the verifier does not read, so the file must still parse. Some hybrid cases carry their own `policy`, which replaces the file's policy for that case: configured public values in other textual forms, and pair lists that are empty, longer than 32 entries, mix a malformed entry with a valid one, or hold entries of the wrong shape.

To regenerate them, run `npm ci` in `vectors/` and in `vectors/erasure-0230`, then `npm run generate` in `vectors/`. `npm run generate` runs the receipt, checkpoint, hybrid, decoder and erasure scripts, then rewrites `vectors/SHA256SUMS`. Regeneration requires Node.js with ML-DSA support (tested with Node.js 24.22.3). Hybrid and erasure signature bytes change on regeneration, but the verdicts remain the same.

All four verifiers must reach the reference verdict on every case, except the known splits below. On a refused hybrid case they must also give the reference's code, and its detail when draft-dogru-cedulon-pq-hybrid-01 names that detail; `draftNamedDetails` in `vectors/hybrid-v1.json` lists those names. Where pq-hybrid-01 names no detail, a verifier may use its own name. On a refused erasure case they must give the reference's code.

## Known splits

In four checkpoint cases, the drafts above and the reference disagree. The reference knows the checkpoint labels -70108 to -70110 (`retentionUntilMs`, `disputePeriodMs`, `countAudience`). None of the three drafts listed above defines these labels, and checkpoint-02 says a further signed label is ignored. The verifiers follow the drafts.

- `optional-retention`
- `optional-audience-public`
- `optional-audience-unknown-unpresented`
- `optional-retention-unpresented`

The tests require each recorded split to remain a disagreement. To check a newer reference release, update the dependency pins, lockfile and recorded version strings, then regenerate the vectors and rerun the four test suites. The erasure records pin the 0.23.0 packages in `vectors/erasure-0230`, not the 0.21.1 packages in `vectors/package.json`.

## Coverage

Some limits cannot occur inside a receipt or checkpoint, because the 16384-octet limit on the payload byte string applies first: a text or byte string of 16384 octets inside the payload, and an input of 65536 octets. `cbor-v1.json` covers these limits on the decoder alone. The vectors do not record `settled-without-ref`, for which the reference packages export no check. A kid collision across the receipt and checkpoint roles is not covered, because the hybrid verifiers here take the receipt role only. A deterministic ML-DSA-87 signature has no case of its own, since a verifier cannot tell it from a hedged one.

## Configured pairs

A hybrid verifier checks the configured pair list as a whole before it reads the evidence, as pq-hybrid-01 states for a policy: 1 to 32 entries, each an object with exactly `ed25519Spki` and `mlDsa87Spki`, each value a public value carrying the canonical SPKI of its algorithm, and no two different DERs of one algorithm sharing a kid. A list that fails is refused as `hybrid-pin-invalid`, even when another entry would verify the evidence. No key is imported at this step. For a list given as JSON, use `cedulon_verify.hybrid.verify_hybrid` (Python), `VerifyHybridReceiptJSON` (Go), `verify_hybrid_receipt_json` (Rust) or `Hybrid.verifyHybridReceiptJson` (Java).

## Reading presented files

Each verifier takes a JSON value the caller has already parsed. pq-hybrid-01 states the file rules: one JSON text, at most 262144 bytes, UTF-8 without a byte order mark, and values nested at most 64 levels deep. Apply them to the bytes before parsing, and treat a file the parser cannot read as refused.

Some parsers stop on a file the drafts admit. Parse with:

- Python: `cedulon_verify.loads`. The `json` module's default stops an integer at 4300 digits, and it accepts `NaN` and `Infinity`, which are not JSON.
- Go: a `json.Decoder` with `UseNumber()`, then check that only whitespace follows the first value. Without `UseNumber()`, a number too large for a `float64` is an error.
- Rust: `serde_json`, which the `cedulon-verify` crate builds with the `arbitrary_precision` feature.
- Java: `Verifier.jsonMapper()`. Jackson's default `ObjectMapper` stops a number at 1000 digits and a member name at 50000 characters or bytes, depending on the input.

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
go test -count=1 ./...
```

Rust 1.89 or later:

```
cd rust
cargo test
```

Java 17 or later, with Maven:

```
cd java
mvn -B test
```

## License

Apache License 2.0. See `LICENSE`.
