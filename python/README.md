# cedulon-verify

An independent verifier for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. It is written from the posted IETF drafts `draft-dogru-cedulon-core-08`, `draft-dogru-cedulon-checkpoint-02` and `draft-dogru-cedulon-pq-hybrid-01`, and has no runtime dependency on the reference implementation.

```
pip install cedulon-verify
```

It needs Python 3.12 or later and uses `cryptography` 48 or later for Ed25519 and ML-DSA-87.

```python
from cedulon_verify import loads, verify_receipt

presented = loads(receipt_text)
result = verify_receipt(presented, issuer_pin_pem)
if not result.ok:
    print("refused:", result.reason)
```

`cedulon_verify.checkpoint.verify_checkpoint` checks an epoch checkpoint the same way. `cedulon_verify.hybrid.verify_hybrid` checks hybrid receipt evidence against the configured key pairs, a list of `{"ed25519Spki": pem, "mlDsa87Spki": pem}`, and a refused result carries a `code` and a `detail` naming the refusal. The pair list is checked as a whole before the evidence is read: 1 to 32 well-formed entries, or `hybrid-pin-invalid`.

`cedulon_verify.erasure.verify` checks an erasure record. Pass the record, the issuer pins (one PEM string or a list of them) and the hybrid policy object (`mode`, `issuerId`, `receiptPairs`, `checkpointPairs`). Parse the record with `loads`. An accepted result has `ok` true. A refusal has `ok` false and `code` set to the refusal name; there is no detail.

```python
from cedulon_verify.erasure import verify

result = verify(record, issuer_pins, hybrid_policy)
if not result.ok:
    print("refused:", result.code)
```

`cedulon_verify.hybrid_records.verify_hybrid_record` checks one case of `vectors/hybrid-records-v1.json`. The kind is `dispute-opening`, `recipient-retention`, `rail-extract`, `effect-extract`, `manifest`, `decision-record`, `inclusion`, `countersign`, `blinded-holder` or `dispute`. Pass the evidence, the caller and a map of pin name to `{"ed25519SpkiPem", "mlDsa87SpkiPem"}`. A dispute sets `report` (`ok`, `guarantee`, `refused` when set, `findings`, `warnings`). Every other kind sets `ok`, and on a refusal `code` and `detail`, including an empty detail.

Parse the presented file with `loads`. The `json` module's default stops an integer at 4300 digits, and a file the drafts admit can hold a longer one; it also accepts `NaN` and `Infinity`, which are not JSON, and `loads` refuses them. Before parsing, apply the file rules of pq-hybrid-01: one JSON text, at most 262144 bytes, UTF-8 without a byte order mark, and values nested at most 64 levels deep.

The package is tested against the shared vectors in [cedulon-verifiers](https://github.com/dogrucanemek-alt/cedulon-verifiers), where the Go, Rust and Java verifiers run the same cases.

License: Apache-2.0.
