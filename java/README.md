# cedulon-verify (Java)

An independent verifier for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend receipts. It is written from the posted IETF drafts `draft-dogru-cedulon-core-08`, `draft-dogru-cedulon-checkpoint-02` and `draft-dogru-cedulon-pq-hybrid-01`, and has no runtime dependency on the reference implementation. It uses Bouncy Castle for Ed25519 and ML-DSA-87 and Jackson for JSON, and needs Java 17 or later.

```xml
<dependency>
  <groupId>io.github.dogrucanemek-alt</groupId>
  <artifactId>cedulon-verify</artifactId>
  <version>0.1.1</version>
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

Parse the presented file with `Verifier.jsonMapper()`. Jackson's default `ObjectMapper` stops a number at 1000 digits and a member name at 50000 characters or bytes, depending on the input, and a file the drafts admit can hold longer ones. Before parsing, apply the file rules of pq-hybrid-01: one JSON text, at most 262144 bytes, UTF-8 without a byte order mark, and values nested at most 64 levels deep. Treat a file that does not parse as refused.

The library is tested against the shared vectors in [cedulon-verifiers](https://github.com/dogrucanemek-alt/cedulon-verifiers), where the Python, Go and Rust verifiers run the same cases.

License: Apache-2.0.
