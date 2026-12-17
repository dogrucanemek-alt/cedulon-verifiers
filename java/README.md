# cedulon-verify (Java)

An independent verifier for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. It is written from the posted IETF drafts `draft-dogru-cedulon-core-08`, `draft-dogru-cedulon-checkpoint-02` and `draft-dogru-cedulon-pq-hybrid-01`, and has no runtime dependency on the reference implementation. It uses Bouncy Castle for Ed25519 and ML-DSA-87 and Jackson for JSON, and needs Java 17 or later.

```xml
<dependency>
  <groupId>io.github.dogrucanemek-alt</groupId>
  <artifactId>cedulon-verify</artifactId>
  <version>0.3.0</version>
</dependency>
```

```java
import com.fasterxml.jackson.databind.JsonNode;
import io.github.dogrucanemek_alt.cedulon.Verifier;

JsonNode presented = Verifier.jsonMapper().readTree(receiptBytes);
Verifier.Result result = Verifier.verifyReceipt(presented, issuerPinPem);
if (!result.ok()) {
  System.out.println("refused: " + result.reason());
}
```

`Verifier.verifyCheckpoint` checks an epoch checkpoint the same way, and `Hybrid.verifyHybridReceipt` checks hybrid receipt evidence against the configured `Hybrid.Pair` values; a refused result carries a code and a detail naming the refusal. The pair list is checked as a whole before the evidence is read: 1 to 32 well-formed entries, or `hybrid-pin-invalid`. `Hybrid.verifyHybridReceiptJson` takes the list as JSON and also checks the shape of each entry.

`Erasure.verify` checks an erasure record. Pass the record, the issuer pins (one PEM string or a list of them) and the hybrid policy object (`mode`, `issuerId`, `receiptPairs`, `checkpointPairs`), each parsed with `Verifier.jsonMapper()`. `ok` is true when the record is accepted, and `code` is null. A refusal has `ok` false and `code` set to the refusal name. There is no detail.

```java
import io.github.dogrucanemek_alt.cedulon.Erasure;

Erasure.Result result = Erasure.verify(record, issuerPins, hybridPolicy);
if (!result.ok()) {
  System.out.println("refused: " + result.code());
}
```

`Sealed.open` opens the sealed objects of a disclosure record. Verify the record first with `Dispute.verifyDisclosureWithPair`: only a successful verification returns the `Dispute.VerifiedRecord` it takes, so the objects are opened against the recipient, record hash, receipt hashes and pair the record signs. The objects may come in any order: each is matched to the receipt its protected `receiptHash` names, and `receiptHashes` and `plaintexts` follow the order of the record's receipt hashes. Each object is its own HPKE context, opened with Bouncy Castle 1.87 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM). A plaintext is `[presentation, pqHalf]` or the compact triple `[presentation, detachedIssuerHalf, holderPqHalf]`. Both forms run one issuer check: the issued header's profile and key lookup, the Ed25519 signature, and the ML-DSA-87 half's header, pair binding and signature. The compact form restores the issuer half's null payload from the issued SD-CWT and checks the holder half under the ML-DSA-87 key claim -71101 names. A two-element plaintext whose issued payload names that claim is `pq-signature-missing`. In the compact triple, an issuer half whose payload is not null is `disclosure-encoding`. Pass the verified record, the hybrid policy, the KEM statement hash in lowercase hex, the 32-octet recipient private key and the sealed objects as a JSON array.

```java
import io.github.dogrucanemek_alt.cedulon.Dispute;
import io.github.dogrucanemek_alt.cedulon.Sealed;

Dispute.Disclosed disclosed = Dispute.verifyDisclosureWithPair(record, opening, policy, pins, heldReceiptHashes);
if (disclosed.ok()) {
  Sealed.Opened opened = Sealed.open(disclosed.record(), policy, kemStatementHash, recipientPrivateKey, sealed);
  if (!opened.ok()) {
    System.out.println("refused: " + opened.code());
  }
}
```

`HybridRecords.verify` checks one case of `vectors/hybrid-records-v1.json`. The kind is `dispute-opening`, `recipient-retention`, `rail-extract`, `effect-extract`, `manifest`, `decision-record`, `inclusion`, `countersign`, `blinded-holder` or `dispute`. Pass the evidence, the caller and the named `Hybrid.Pair` values, parsed with `Verifier.jsonMapper()`. A dispute sets `hasReport` and returns `ok`, `guarantee`, `refused` when set, `findings` and `warnings`. Every other kind returns `result`: `ok`, and on a refusal `code` and `detail`, including an empty detail.

Parse the presented file with `Verifier.jsonMapper()`. Jackson's default `ObjectMapper` stops a number at 1000 digits and a member name at 50000 characters or bytes, depending on the input, and a file the drafts admit can hold longer ones. Before parsing, apply the file rules of pq-hybrid-01: one JSON text, at most 262144 bytes, UTF-8 without a byte order mark, and values nested at most 64 levels deep. Treat a file that does not parse as refused.

The library is tested against the shared vectors in [cedulon-verifiers](https://github.com/dogrucanemek-alt/cedulon-verifiers), where the Python, Go and Rust verifiers run the same cases; the Python verifier does not open sealed disclosures, so the sealed vectors run in Go, Rust and Java.

License: Apache-2.0.
