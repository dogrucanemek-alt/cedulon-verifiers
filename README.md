# cedulon-verifiers

Independent verifiers for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. All four verifiers implement the posted IETF drafts independently and have no runtime dependency on the reference implementation:

- `draft-dogru-cedulon-core-08`: spend receipts
- `draft-dogru-cedulon-checkpoint-02`: epoch checkpoints
- `draft-dogru-cedulon-pq-hybrid-01`: Ed25519 and ML-DSA-87 hybrid signatures, for spend receipts

Each verifier also checks an erasure record: a hybrid COSE_Sign1 whose content type is `application/cedulon-erasure-record`. Those cases live in `vectors/erasure-v1.json`.

`vectors/dispute-v1.json` holds dispute openings, disclosure records and recipient retention statements. Those records follow `spec/notes/disclosure-record.md`. The Python, Go, Rust and Java verifiers check these records.

`vectors/sealed-v1.json` holds eight sealed disclosures and the draft-ietf-hpke-pq-05 Appendix A.6 known-answer test. The Go, Rust and Java verifiers open sealed disclosures using Go 1.27 `crypto/hpke`, Rust `hpke` 0.15.3 and Bouncy Castle 1.87, respectively. All three check the draft-ietf-hpke-pq-05 Appendix A.6 known-answer test. The Python verifier still does not open sealed disclosures; it waits for a maintained library that supports HPKE MLKEM1024-P384 with `aad`.

`vectors/sealed-v2.json` holds six sealed disclosures in two groups, generated from the published `@cedulon/*@0.25.0` packages. The holder group lists one receipt whose issued payload names claim -71101: the compact triple opens, the same receipt as a two-element plaintext is `pq-signature-missing`, a changed holder half is `pq-signature-bad`, a holder half taken from a receipt the record does not list is `pq-suite-mismatch`, and an issuer half that carries a one-octet payload is `disclosure-encoding`. The classic group lists one receipt that names no claim -71101 and opens as a two-element plaintext. The Go, Rust and Java verifiers open this file. The Python verifier still does not open sealed disclosures.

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

`vectors/` holds 735 verification cases (155 receipts, 133 checkpoints, 211 hybrid-signed receipts, 75 erasure records, 45 dispute cases and 116 hybrid records) and 102 decoder cases in `cbor-v1.json`. The receipt, checkpoint and hybrid scripts generate their cases using `@cedulon/receipts`, `@cedulon/checkpoint` and `@cedulon/cose` at 0.21.1 and record the reference implementation's verdict for each case: accept or refuse. For a refused hybrid case they also record the reference's code and detail, for a refused decoder case the name the reference decoder gives, and for an accepted receipt the grammar findings the reference's claim checks give (`malformed-amount` and the malformed hash findings). The Python and Go verifiers report those findings and are compared on them; the Rust and Java verifiers do not report findings.

`vectors/erasure-v1.json` holds the 75 erasure records. `generate-erasure.mjs` generates them from the published `@cedulon/cose`, `@cedulon/core` and `@cedulon/receipts` at 0.23.0. That install lives in `vectors/erasure-0230`, with its own lockfile, so the receipt, checkpoint and hybrid scripts keep `@cedulon/receipts`, `@cedulon/checkpoint` and `@cedulon/cose` at 0.21.1. Each erasure case records the reference verdict and, when the reference refuses, its code. ML-DSA-87 signing is hedged, so regenerating that file changes signature bytes but not the case ids or the verdicts. A refused erasure case has no detail: the verifiers return the code only. `vectors/SHA256SUMS` is the SHA-256 of every vector file: lowercase hex, two spaces, the file name, one file per line. The sum file itself is not listed. `vectors/erasure-verdicts.json` records each erasure case's id and verdict, and the code of each refusal; regeneration must keep them. `npm test` in `vectors/` checks the sums, the published package pins of the erasure records, and those verdicts. The vector files are stored byte for byte (`.gitattributes`), so the sums hold on every platform.

`vectors/dispute-v1.json` holds 45 dispute cases. Twenty-five follow `spec/notes/disclosure-record.md`: seven dispute openings, eight disclosure records and ten dispute chains. The other twenty corrupt one hex member of an accepted chain, five ways each: the opening `coseHex`, the disclosure `coseHex`, the disclosure `pqCoseHex`, and the retention `coseHex`. `generate-dispute.mjs` generates them from the published `@cedulon/core`, `@cedulon/cose`, `@cedulon/receipts`, `@cedulon/audit`, `@cedulon/checkpoint`, `@cedulon/effect-extract`, `@cedulon/manifest` and `@cedulon/x402-adapter` at 0.23.0. That install lives in `vectors/dispute-0230`, with its own lockfile. An opening or disclosure case records `ok` and, when the reference refuses, the code. A dispute case records the report: `ok`, `guarantee`, `refused` when the reference sets it, and the codes in `findings` and in `warnings`. An opening case also records the report the dispute chain gives for that opening. ML-DSA-87 signing is hedged, so regenerating the file changes signature bytes and not those results. `npm test` in `vectors/` checks the 45 names and kinds, the shape of each expected result, and the published package pins. The Python, Go, Rust and Java verifiers read the file.

`vectors/hybrid-records-v1.json` holds 116 hybrid-record cases: 13 dispute openings, 11 recipient-retention statements, 13 rail extracts, 11 effect extracts, 11 manifests, 11 decision records, 11 inclusion envelopes, 11 countersignatures, 16 blinded holder presentations and 8 dispute chains. It has no standalone erasure record, no standalone disclosure record, no sealed object and no pin file. The reference names the published `@cedulon/*@0.24.0` packages from the npm registry. Each package's version and integrity are the values in `vectors/hybrid-records-0240/package-lock.json`. The cases were written from Cedulon commit `80313fe54f37b002109b13984d3842a8d8641045` and were not regenerated. For each case already in `hybrid-records-v1.json`, `node generate-hybrid-records.mjs --published` runs that install on the case's input and compares the result with the case's expected result. It does not check that the file holds every case the packages could produce. That command is separate from `npm run generate` and does not rewrite the other vector files. `--local` remains a second check, against a prepared tree whose manifests say 0.23.0 and which is not the published registry packages, and it compares those same cases. A refusal keeps the reference verdict, code and detail, including an empty detail. A dispute keeps the report: `ok`, `guarantee`, `refused` when the reference sets it, and the codes in `findings` and `warnings`. The case id is not a verdict. ML-DSA-87 signing is hedged, so a regeneration compares case ids, kinds and expected results, and does not require the same signature bytes. `vectors/hybrid-records-local` is the local provenance and `vectors/hybrid-records-0240` is the published one. Python, Go, Rust and Java check every case.

`vectors/sealed-v2.json` holds six sealed disclosures in two groups. `generate-sealed-v2.mjs` generates them from the published `@cedulon/cose`, `@cedulon/disclosure-hpke` and `@cedulon/receipts` at 0.25.0, and from the packages that install locks beside them. That install lives in `vectors/sealed-0250`, with its own lockfile, so `vectors/sealed-v1.json` keeps the 0.23.0 packages in `vectors/sealed-0230`. The holder group lists one receipt whose issued payload names claim -71101. The compact triple opens. The same receipt as a two-element plaintext is `pq-signature-missing`. A changed holder half is `pq-signature-bad`. A holder half taken from a receipt the record does not list is `pq-suite-mismatch`. An issuer half that carries a one-octet payload is `disclosure-encoding`; that plaintext stays within 14336 octets. The classic group lists one receipt that names no claim -71101, and its two-element plaintext opens. Each case records the reference verdict and, when the reference refuses, its code. An opened case also records the opened claims and the plaintext. ML-DSA-87 signing is hedged, so regenerating the file changes signature bytes and not the case ids, verdicts, codes, opened claims or plaintext lengths. `npm test` in `vectors/` checks the six cases, the sums and the published package pins. The Go, Rust and Java verifiers open this file. The Python verifier still does not open sealed disclosures.

The Python, Go, Rust and Java verifiers refuse an extra member on a disclosure as draft-dogru-cedulon-pq-hybrid-01 requires, and Cedulon 0.23.0 accepts it. They read the disclosure's shape first (the three wrapper members, `hybrid` 1, a string `pqCoseHex`, and the receipt body) and refuse an extra member only after it, as the reference does: a record with both a shape fault and an extra member is `dispute-shape`. Hex-length checks on a dispute opening, on both halves of a disclosure, on a retention statement, and on both halves of an erasure record count UTF-16 code units, as the reference does.

Some cases write a JSON number in another form, such as `1e0` or `1700000000000.0`. A number is the value of its token, so these compare equal to `1` and `1700000000000`. A non-finite number used as a version or a claim is refused. The integers of a signed payload must lie between -(2^53-1) and 2^53-1; four receipt cases cover both ends of that range and the integer just outside each end. One receipt case holds a 4301-digit integer in a member the verifier does not read, so the file must still parse. Some hybrid cases carry their own `policy`, which replaces the file's policy for that case: configured public values in other textual forms, and pair lists that are empty, longer than 32 entries, mix a malformed entry with a valid one, or hold entries of the wrong shape.

To regenerate them, run `npm ci` in `vectors/`, in `vectors/erasure-0230`, in `vectors/dispute-0230`, in `vectors/sealed-0230`, and in `vectors/sealed-0250`, then `npm run generate` in `vectors/`. `npm run generate` runs the receipt, checkpoint, hybrid, decoder, erasure, dispute, sealed and sealed-v2 scripts, then rewrites `vectors/SHA256SUMS`. It does not run `generate-hybrid-records.mjs`. Regenerate the hybrid records with `node generate-hybrid-records.mjs` in `vectors/`: `--local` reads `hybrid-records-local` and checks a prepared tree, `--published` reads `hybrid-records-0240` after `npm ci` there and runs the published `@cedulon/*@0.24.0` install on the input of each case already in `hybrid-records-v1.json` and compares the result with that case's expected result. It does not check that the file holds every case the packages could produce. `--check --root` compares an already built tree the same way. Regeneration requires Node.js with ML-DSA support (tested with Node.js 24.22.3). Hybrid, erasure and dispute signature bytes change on regeneration, but the verdicts and the dispute results remain the same.

Python, Go, Rust and Java check `vectors/receipts-v1.json`, `vectors/checkpoints-v1.json`, `vectors/hybrid-v1.json`, `vectors/erasure-v1.json`, `vectors/cbor-v1.json`, `vectors/dispute-v1.json` and `vectors/hybrid-records-v1.json`. On the receipt, checkpoint, hybrid, erasure, decoder and dispute files, they must reach the reference verdict, except the known splits below. On a refused hybrid case they must also give the reference's code, and its detail when draft-dogru-cedulon-pq-hybrid-01 names that detail; `draftNamedDetails` in `vectors/hybrid-v1.json` lists those names. Where pq-hybrid-01 names no detail, a verifier may use its own name. On a refused erasure case they must give the reference's code. On a refused decoder case they must give the name the reference decoder gives. The Python, Go, Rust and Java verifiers must match every dispute case in `vectors/dispute-v1.json`: `ok` and `code` for an opening or a disclosure, and for a dispute the whole report (`ok`, `guarantee`, `refused` when it is set, and the `findings` and `warnings` codes). On `vectors/hybrid-records-v1.json` the same four verifiers match every case: the verdict, and the code and detail whenever the reference records them, including an empty detail; a dispute matches the whole report. `vectors/sealed-v2.json` is checked in `vectors/`. The Go, Rust and Java verifiers open it. Python does not. The Python verifier still does not open sealed disclosures.

## Known splits

In four checkpoint cases, the drafts above and the reference disagree. The reference knows the checkpoint labels -70108 to -70110 (`retentionUntilMs`, `disputePeriodMs`, `countAudience`). None of the three drafts listed above defines these labels, and checkpoint-02 says a further signed label is ignored. The verifiers follow the drafts.

- `optional-retention`
- `optional-audience-public`
- `optional-audience-unknown-unpresented`
- `optional-retention-unpresented`

A JSON string that holds a lone UTF-16 surrogate escape, such as `"\ud800"` in a dispute `coseHex`, is read differently by the four JSON parsers: Python and Java keep the unit, Go replaces it with U+FFFD, and Rust (`serde_json`) refuses the document. Python, Go and Java then refuse the value as `hex-odd`; Rust gives a parse error before any check runs. No vector holds such a string.

The tests require each recorded split to remain a disagreement. To check a newer reference release, update the dependency pins, lockfile and recorded version strings, then regenerate the vectors and rerun the four test suites. The erasure records pin the 0.23.0 packages in `vectors/erasure-0230`, not the 0.21.1 packages in `vectors/package.json`. The dispute records pin the 0.23.0 packages in `vectors/dispute-0230`. The hybrid records pin the published 0.24.0 packages in `vectors/hybrid-records-0240`. `vectors/sealed-v2.json` pins the published 0.25.0 packages in `vectors/sealed-0250`.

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
