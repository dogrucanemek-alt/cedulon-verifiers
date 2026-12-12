# cedulon-verifiers

Independent verifiers for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. All four verifiers implement the posted IETF drafts independently and have no runtime dependency on the reference implementation:

- `draft-dogru-cedulon-core-08`: spend receipts
- `draft-dogru-cedulon-checkpoint-02`: epoch checkpoints
- `draft-dogru-cedulon-pq-hybrid-01`: Ed25519 and ML-DSA-87 hybrid signatures, for spend receipts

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

## Shared vectors

`vectors/` holds 143 cases: 56 receipts, 44 checkpoints and 43 hybrid-signed receipts. The scripts in this repository generate the cases using `@cedulon/receipts`, `@cedulon/checkpoint` and `@cedulon/cose` at 0.21.1 and record the reference implementation's verdict for each case: accept or refuse.

Some cases write a JSON number in another form, such as `1e0` or `1700000000000.0`. A number is the value of its token, so these compare equal to `1` and `1700000000000`. A non-finite number used as a version or a claim is refused. The integers of a signed payload must lie between -(2^53-1) and 2^53-1; four receipt cases cover both ends of that range and the integer just outside each end. One receipt case holds a 4301-digit integer in a member the verifier does not read, so the file must still parse. Some hybrid cases carry their own `policy`, which replaces the file's policy for that case; they present the configured ML-DSA-87 public value in other textual forms.

To regenerate them, run `npm ci` and `npm run generate` in `vectors/`. Regeneration requires Node.js with ML-DSA support (tested with Node.js 24.22.3). Hybrid signature bytes change on regeneration, but the verdicts remain the same.

All four verifiers must reach the reference verdict on every case, except the known splits below.

## Known splits

In four checkpoint cases, the drafts above and the reference disagree. The reference knows the checkpoint labels -70108 to -70110 (`retentionUntilMs`, `disputePeriodMs`, `countAudience`). None of the three drafts listed above defines these labels, and checkpoint-02 says a further signed label is ignored. The verifiers follow the drafts.

- `optional-retention`
- `optional-audience-public`
- `optional-audience-unknown-unpresented`
- `optional-retention-unpresented`

The tests require each recorded split to remain a disagreement. To check a newer reference release, update the dependency pins, lockfile and recorded version strings, then regenerate the vectors and rerun the four test suites.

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
go test ./...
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
