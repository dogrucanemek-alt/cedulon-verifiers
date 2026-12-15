package io.github.dogrucanemek_alt.cedulon;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Dispute openings, disclosure records and retention statements. The functions under test take a
 * case's inputs only. This file reads vectors/dispute-v1.json and compares. The 45 main results
 * and the 12 opening chain reports are 57 comparisons.
 */
class DisputeTest {
  private static final byte[] CTY = "application/cedulon-disclosure-record".getBytes();
  private static final JsonNode FILE;

  static {
    try {
      FILE = Verifier.jsonMapper().readTree(Path.of("..", "vectors", "dispute-v1.json").toFile());
    } catch (IOException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  private static List<JsonNode> cases() {
    List<JsonNode> out = new ArrayList<>();
    FILE.get("cases").forEach(out::add);
    return out;
  }

  private static JsonNode byId(String id) {
    for (JsonNode c : cases()) {
      if (id.equals(c.get("id").textValue())) {
        return c.deepCopy();
      }
    }
    throw new AssertionError(id);
  }

  private static List<String> texts(JsonNode node) {
    List<String> out = new ArrayList<>();
    if (node != null && node.isArray()) {
      node.forEach(item -> out.add(item.asText()));
    }
    out.sort(String::compareTo);
    return out;
  }

  private static void assertVerdict(Dispute.Verdict result, JsonNode expected, String label) {
    assertEquals(expected.get("ok").booleanValue(), result.ok(), label);
    if (expected.get("ok").booleanValue()) {
      assertNull(result.code(), label);
    } else {
      assertEquals(expected.get("code").textValue(), result.code(), label);
    }
  }

  private static void assertReport(Dispute.Report result, JsonNode expected, String label) {
    assertEquals(expected.get("ok").booleanValue(), result.ok(), label + " " + result.refused());
    assertEquals(expected.get("guarantee").textValue(), result.guarantee(), label);
    if (expected.has("refused")) {
      assertEquals(expected.get("refused").textValue(), result.refused(), label);
    } else {
      assertNull(result.refused(), label);
    }
    assertEquals(texts(expected.get("findings")), sorted(result.findings()), label);
    assertEquals(texts(expected.get("warnings")), sorted(result.warnings()), label);
  }

  private static List<String> sorted(List<String> in) {
    List<String> out = new ArrayList<>(in);
    out.sort(String::compareTo);
    return out;
  }

  private static byte[] replaceOnce(byte[] hay, byte[] oldBytes, byte[] neu) {
    assertEquals(oldBytes.length, neu.length);
    assertFalse(Arrays.equals(oldBytes, neu));
    int found = indexOf(hay, oldBytes, 0);
    assertTrue(found >= 0 && indexOf(hay, oldBytes, found + 1) < 0);
    byte[] out = Arrays.copyOf(hay, hay.length);
    System.arraycopy(neu, 0, out, found, neu.length);
    return out;
  }

  private static int indexOf(byte[] hay, byte[] needle, int from) {
    for (int i = from; i + needle.length <= hay.length; i++) {
      if (Arrays.equals(hay, i, i + needle.length, needle, 0, needle.length)) {
        return i;
      }
    }
    return -1;
  }

  private static byte[] digest(String algorithm, byte[] data) {
    try {
      return MessageDigest.getInstance(algorithm).digest(data);
    } catch (Exception e) {
      throw new AssertionError(e);
    }
  }

  private static String disclosureCode(JsonNode c) {
    Dispute.Verdict result = Dispute.verifyDisclosure(
        c.get("disclosure"), c.get("opening"), c.get("policy"), c.get("pins"), c.get("heldReceiptHashes"));
    assertFalse(result.ok());
    return result.code();
  }

  @Test
  void disputeFileHas45CasesAnd12Openings() {
    assertEquals(45, cases().size());
    assertEquals(12, cases().stream().filter(c -> "opening".equals(c.get("kind").textValue())).count());
  }

  @Test
  void disputeVectorsCompare57() {
    int compared = 0;
    List<String> failures = new ArrayList<>();
    for (JsonNode c : cases()) {
      String id = c.get("id").textValue();
      String kind = c.get("kind").textValue();
      compared++;
      if ("opening".equals(kind)) {
        Dispute.Verdict result = Dispute.verifyOpening(c.get("opening"), c.get("pins"), c.get("heldReceiptHashes"));
        if (result.ok() != c.get("expected").get("ok").booleanValue()
            || (!result.ok() && !c.get("expected").get("code").textValue().equals(result.code()))
            || (result.ok() && result.code() != null)) {
          failures.add(id + ": " + result.ok() + " " + result.code());
        }
      } else if ("disclosure".equals(kind)) {
        Dispute.Verdict result = Dispute.verifyDisclosure(
            c.get("disclosure"), c.get("opening"), c.get("policy"), c.get("pins"), c.get("heldReceiptHashes"));
        if (result.ok() != c.get("expected").get("ok").booleanValue()
            || (!result.ok() && !c.get("expected").get("code").textValue().equals(result.code()))
            || (result.ok() && result.code() != null)) {
          failures.add(id + ": " + result.ok() + " " + result.code());
        }
      } else {
        boolean present = c.has("retention");
        Dispute.Report result = Dispute.verifyDispute(
            c.get("opening"), c.get("disclosure"), c.get("pins"), c.get("heldReceiptHashes"), c.get("policy"),
            present ? c.get("retention") : null, present);
        if (!sameReport(result, c.get("expected"))) {
          failures.add(id + ": refused " + result.refused());
        }
      }
      if ("opening".equals(kind)) {
        JsonNode chain = c.get("chain");
        Dispute.Report report = Dispute.verifyDispute(
            c.get("opening"), chain.get("disclosure"), c.get("pins"), c.get("heldReceiptHashes"), chain.get("policy"),
            null, false);
        compared++;
        if (!sameReport(report, chain.get("report"))) {
          failures.add(id + " chain: refused " + report.refused());
        }
      }
    }
    assertEquals(57, compared, "comparisons");
    assertTrue(failures.isEmpty(), String.join("\n", failures));
  }

  private static boolean sameReport(Dispute.Report result, JsonNode expected) {
    String refused = expected.has("refused") ? expected.get("refused").textValue() : null;
    return result.ok() == expected.get("ok").booleanValue()
        && expected.get("guarantee").textValue().equals(result.guarantee())
        && (refused == null ? result.refused() == null : refused.equals(result.refused()))
        && texts(expected.get("findings")).equals(sorted(result.findings()))
        && texts(expected.get("warnings")).equals(sorted(result.warnings()));
  }

  private static Map<String, List<String>> expectedClaims() {
    List<String> empty = List.of();
    return Map.ofEntries(
        Map.entry("chain", empty),
        Map.entry("window", empty),
        Map.entry("count", empty),
        Map.entry("totals", List.of("amount", "currency")),
        Map.entry("checkpoint-head", empty),
        Map.entry("checkpoint-chain", empty),
        Map.entry("equivocation", empty),
        Map.entry("manifest-terms", List.of("amount", "currency", "payee")),
        Map.entry("manifest-cover", empty),
        Map.entry("manifest-pin", empty),
        Map.entry("manifest-body", empty),
        Map.entry("hash-grammar", empty),
        Map.entry("ref-sieve", List.of("x402PaymentRef")),
        Map.entry("boundary", List.of("amount", "currency", "x402PaymentRef")),
        Map.entry("duplicate-ref", List.of("x402PaymentRef")),
        Map.entry("duplicate-nonce", List.of("x402PaymentRef")),
        Map.entry("step-8-match", List.of("amount", "currency", "x402PaymentRef")),
        Map.entry("step-8-completeness", List.of("x402PaymentRef")),
        Map.entry("repeated-ref", List.of("amount", "currency", "x402PaymentRef")),
        Map.entry("beneficiary", List.of("payee")),
        Map.entry("counterparty-unbound", empty),
        Map.entry("countersign", List.of("payee")),
        Map.entry("delivery", empty),
        Map.entry("aborted", empty),
        Map.entry("extract-rows", empty),
        Map.entry("extract-signature", empty),
        Map.entry("extract-scope", empty),
        Map.entry("issuer-pin", empty),
        Map.entry("retention-audience", empty),
        Map.entry("checkpoint-time-anchor", empty),
        Map.entry("extract-time-anchor", empty),
        Map.entry("witness", empty),
        Map.entry("receipt-payload", List.of("amount", "currency", "payee", "payer", "x402PaymentRef")),
        Map.entry("decision-match", empty),
        Map.entry("decision-expects-row", empty),
        Map.entry("decision-duplicate-ref", empty),
        Map.entry("decision-aggregate", empty),
        Map.entry("decision-chain", empty),
        Map.entry("decision-window", empty));
  }

  @Test
  void controlTable() {
    Map<String, List<String>> got = Dispute.checkClaims();
    Map<String, List<String>> want = expectedClaims();
    assertEquals(39, got.size());
    assertEquals(39, want.size());
    for (var entry : want.entrySet()) {
      assertEquals(entry.getValue(), got.get(entry.getKey()), entry.getKey());
      assertEquals("ok", Dispute.checkName(entry.getKey()));
    }
    for (String name : List.of("not-a-check", "__proto__", "constructor", "toString")) {
      assertEquals("unknown-check", Dispute.checkName(name));
    }
    assertEquals("structural-claim", Dispute.claimRefusal("nonce", List.of("nonce"), List.of("totals")));
    assertEquals("claim-not-requested", Dispute.claimRefusal("amount", List.of(), List.of("totals")));
    assertEquals("claim-outside-check", Dispute.claimRefusal("payer", List.of("payer"), List.of("totals")));
    assertNull(Dispute.claimRefusal("payer", List.of("payer"), List.of("receipt-payload")));
    assertNull(Dispute.claimRefusal("amount", List.of("amount"), List.of("totals")));
    assertEquals("claim-outside-check", Dispute.claimRefusal("amount", List.of("amount"), List.of("step-8-completeness")));
    assertNull(Dispute.claimRefusal("x402PaymentRef", List.of("x402PaymentRef"), List.of("step-8-completeness")));
    assertEquals("claim-outside-check", Dispute.claimRefusal("amount", List.of("amount"), List.of("chain")));
    for (String row : List.of("step-8-match", "repeated-ref", "boundary")) {
      assertNull(Dispute.claimRefusal("currency", List.of("currency"), List.of(row)), row);
      assertNull(Dispute.claimRefusal("amount", List.of("amount", "currency", "x402PaymentRef"), List.of(row)), row);
    }
    for (String row : List.of("ref-sieve", "duplicate-ref", "duplicate-nonce")) {
      assertNull(Dispute.claimRefusal("x402PaymentRef", List.of("x402PaymentRef"), List.of(row)), row);
    }
    for (String row : List.of("manifest-terms", "beneficiary", "countersign")) {
      assertNull(Dispute.claimRefusal("payee", List.of("payee"), List.of(row)), row);
    }
  }

  @Test
  void bothSignatures() {
    JsonNode classic = byId("disclosure-accepted");
    ObjectNode disclosure = (ObjectNode) classic.get("disclosure");
    ObjectNode receipt = (ObjectNode) disclosure.get("receipt");
    byte[] original = HexFormat.of().parseHex(receipt.get("coseHex").textValue());
    byte[] flipped = Arrays.copyOf(original, original.length);
    flipped[flipped.length - 1] ^= 1;
    byte[] pq = replaceOnce(HexFormat.of().parseHex(disclosure.get("pqCoseHex").textValue()), digest("SHA-384", original), digest("SHA-384", flipped));
    receipt.put("coseHex", HexFormat.of().formatHex(flipped));
    disclosure.put("pqCoseHex", HexFormat.of().formatHex(pq));
    Dispute.Verdict refused = Dispute.verifyDisclosure(
        disclosure, classic.get("opening"), classic.get("policy"), classic.get("pins"), classic.get("heldReceiptHashes"));
    assertFalse(refused.ok());
    assertEquals("classic-signature-bad", refused.code());

    JsonNode post = byId("disclosure-accepted");
    disclosure = (ObjectNode) post.get("disclosure");
    byte[] pqBytes = HexFormat.of().parseHex(disclosure.get("pqCoseHex").textValue());
    pqBytes[pqBytes.length - 1] ^= 1;
    disclosure.put("pqCoseHex", HexFormat.of().formatHex(pqBytes));
    refused = Dispute.verifyDisclosure(
        disclosure, post.get("opening"), post.get("policy"), post.get("pins"), post.get("heldReceiptHashes"));
    assertFalse(refused.ok());
    assertEquals("pq-signature-bad", refused.code());
  }

  @Test
  void theSamePayloadUnderBoth() throws Refusal {
    JsonNode c = byId("disclosure-accepted");
    ObjectNode disclosure = (ObjectNode) c.get("disclosure");
    byte[] raw = HexFormat.of().parseHex(disclosure.get("pqCoseHex").textValue());
    byte[] payload = ((Cbor.Bytes) ((List<?>) Cbor.decode(raw)).get(2)).value();
    byte[] changed = Arrays.copyOf(payload, payload.length);
    changed[0] ^= 1;
    disclosure.put("pqCoseHex", HexFormat.of().formatHex(replaceOnce(raw, payload, changed)));
    assertEquals("pq-suite-mismatch", disclosureCode(c));
  }

  private static String swapContentType(String hexText) {
    byte[] other = "application/cedulon-disclosure-recorX".getBytes();
    assertEquals(CTY.length, other.length);
    return HexFormat.of().formatHex(replaceOnce(HexFormat.of().parseHex(hexText), CTY, other));
  }

  @Test
  void disclosureContentType() {
    JsonNode c = byId("disclosure-accepted");
    ((ObjectNode) c.get("disclosure")).put("pqCoseHex", swapContentType(c.get("disclosure").get("pqCoseHex").textValue()));
    assertEquals("pq-suite-mismatch", disclosureCode(c));
  }

  @Test
  void classicContentType() {
    JsonNode c = byId("disclosure-accepted");
    ((ObjectNode) c.get("disclosure").get("receipt")).put("coseHex", swapContentType(c.get("disclosure").get("receipt").get("coseHex").textValue()));
    assertEquals("pq-suite-mismatch", disclosureCode(c));
  }

  @Test
  void claimsAndClassicContentType() {
    JsonNode c = byId("disclosure-accepted");
    ObjectNode receipt = (ObjectNode) c.get("disclosure").get("receipt");
    receipt.put("coseHex", swapContentType(receipt.get("coseHex").textValue()));
    ((ObjectNode) receipt.get("claims")).put("disputeId", receipt.get("claims").get("disputeId").textValue() + "x");
    assertEquals("pq-suite-mismatch", disclosureCode(c));
  }

  @Test
  void claimAndPqExtraDigit() {
    JsonNode c = byId("disclosure-accepted");
    ObjectNode receipt = (ObjectNode) c.get("disclosure").get("receipt");
    ((ObjectNode) receipt.get("claims")).put("disputeId", receipt.get("claims").get("disputeId").textValue() + "x");
    ((ObjectNode) c.get("disclosure")).put("pqCoseHex", c.get("disclosure").get("pqCoseHex").textValue() + "0");
    assertEquals("pq-signature-bad", disclosureCode(c));
  }

  @Test
  void cedulonPair() {
    JsonNode c = byId("disclosure-accepted");
    byte[] classic = HexFormat.of().parseHex(c.get("disclosure").get("receipt").get("coseHex").textValue());
    byte[] digest = digest("SHA-384", classic);
    byte[] raw = HexFormat.of().parseHex(c.get("disclosure").get("pqCoseHex").textValue());
    int found = indexOf(raw, digest, 0);
    assertTrue(found >= 0 && indexOf(raw, digest, found + 1) < 0);
    raw[found] ^= 1;
    ((ObjectNode) c.get("disclosure")).put("pqCoseHex", HexFormat.of().formatHex(raw));
    assertEquals("pq-suite-mismatch", disclosureCode(c));
  }

  @Test
  void configuredKeyPair() {
    JsonNode c = byId("disclosure-accepted");
    String other = byId("unpinned-signer").get("opening").get("publicKeyPem").textValue();
    ObjectNode pair = (ObjectNode) c.get("policy").get("receiptPairs").get(0).deepCopy();
    pair.put("ed25519Spki", other);
    ((ObjectNode) c.get("policy")).set("receiptPairs", Verifier.jsonMapper().createArrayNode().add(pair));
    assertEquals("issuer-key-mismatch", disclosureCode(c));
  }

  @Test
  void absentPqCoseHex() {
    JsonNode c = byId("disclosure-accepted");
    ((ObjectNode) c.get("disclosure")).remove("pqCoseHex");
    assertEquals("dispute-shape", disclosureCode(c));
  }

  @Test
  void extraMember() {
    JsonNode c = byId("dispute-accepted");
    ((ObjectNode) c.get("disclosure")).put("displayName", "shown");
    Dispute.Verdict result = Dispute.verifyDisclosure(
        c.get("disclosure"), c.get("opening"), c.get("policy"), c.get("pins"), c.get("heldReceiptHashes"));
    assertFalse(result.ok());
    assertEquals("pq-suite-mismatch", result.code());
    Dispute.Report report = Dispute.verifyDispute(
        c.get("opening"), c.get("disclosure"), c.get("pins"), c.get("heldReceiptHashes"), c.get("policy"),
        c.get("retention"), true);
    assertFalse(report.ok());
    assertEquals("pq-suite-mismatch", report.refused());
    assertEquals("conditional", report.guarantee());
    assertTrue(report.findings().isEmpty() && report.warnings().isEmpty());
  }

  @Test
  void missingMemberAndExtraMember() {
    JsonNode c = byId("disclosure-accepted");
    ((ObjectNode) c.get("disclosure")).remove("pqCoseHex");
    ((ObjectNode) c.get("disclosure")).put("displayName", "shown");
    assertEquals("dispute-shape", disclosureCode(c));
  }

  @Test
  void wrapperShapeBeforeExtraMember() {
    record Row(String name, java.util.function.Consumer<ObjectNode> edit, boolean extra, String code) {}
    List<Row> rows = List.of(
        new Row("hybrid 2 and an extra member", r -> r.put("hybrid", 2), true, "dispute-shape"),
        new Row("pqCoseHex a number and an extra member", r -> r.put("pqCoseHex", 7), true, "dispute-shape"),
        new Row("receipt without signature and an extra member", r -> ((ObjectNode) r.get("receipt")).remove("signature"), true, "dispute-shape"),
        new Row("empty pqCoseHex", r -> r.put("pqCoseHex", ""), false, "pq-signature-missing"),
        new Row("empty pqCoseHex and an extra member", r -> r.put("pqCoseHex", ""), true, "pq-suite-mismatch"),
        new Row("claims an array and an extra member", r -> ((ObjectNode) r.get("receipt")).putArray("claims"), true, "pq-suite-mismatch"),
        new Row("claims an array", r -> ((ObjectNode) r.get("receipt")).putArray("claims"), false, "pq-suite-mismatch"));
    for (Row row : rows) {
      JsonNode c = byId("disclosure-accepted");
      ObjectNode record = (ObjectNode) c.get("disclosure");
      row.edit().accept(record);
      if (row.extra()) {
        record.put("displayName", "shown");
      }
      assertEquals(row.code(), disclosureCode(c), row.name());
    }
  }

  @Test
  void recordHashBinding() {
    JsonNode bad = byId("opening-unverified");
    Dispute.Verdict opening = Dispute.verifyOpening(bad.get("opening"), bad.get("pins"), bad.get("heldReceiptHashes"));
    assertTrue(opening.ok());
    String digest = HexFormat.of().formatHex(digest("SHA-256", HexFormat.of().parseHex(bad.get("opening").get("coseHex").textValue())));
    assertFalse(digest.equals(bad.get("disclosure").get("receipt").get("claims").get("openingHash").textValue()));
    assertEquals("opening-unverified", disclosureCode(bad));

    JsonNode good = byId("dispute-accepted");
    String bound = HexFormat.of().formatHex(digest("SHA-256", HexFormat.of().parseHex(good.get("disclosure").get("receipt").get("coseHex").textValue())));
    assertEquals(bound, good.get("retention").get("claims").get("disclosureHash").textValue());
    JsonNode hashed = byId("retention-record-hash");
    Dispute.Verdict disclosed = Dispute.verifyDisclosure(
        hashed.get("disclosure"), hashed.get("opening"), hashed.get("policy"), hashed.get("pins"), hashed.get("heldReceiptHashes"));
    assertTrue(disclosed.ok(), disclosed.code());
    Dispute.Report report = Dispute.verifyDispute(
        hashed.get("opening"), hashed.get("disclosure"), hashed.get("pins"), hashed.get("heldReceiptHashes"), hashed.get("policy"),
        hashed.get("retention"), true);
    assertFalse(report.ok());
    assertEquals("retention-record-hash", report.refused());
    assertEquals("conditional", report.guarantee());
    assertTrue(report.findings().isEmpty() && report.warnings().isEmpty());
  }

  @Test
  void absentRetentionAgainstNull() {
    JsonNode c = byId("dispute-accepted");
    Dispute.Report absent = Dispute.verifyDispute(
        c.get("opening"), c.get("disclosure"), c.get("pins"), c.get("heldReceiptHashes"), c.get("policy"), null, false);
    assertTrue(absent.ok());
    assertEquals("conditional", absent.guarantee());
    assertNull(absent.refused());
    assertEquals(List.of("recipient-retention-unstated"), absent.warnings());
    Dispute.Report report = Dispute.verifyDispute(
        c.get("opening"), c.get("disclosure"), c.get("pins"), c.get("heldReceiptHashes"), c.get("policy"), NullNode.getInstance(), true);
    assertFalse(report.ok());
    assertEquals("dispute-shape", report.refused());
    assertEquals("conditional", report.guarantee());
    assertTrue(report.findings().isEmpty() && report.warnings().isEmpty());
  }

  @Test
  void recipientClaimsExceedCheck() {
    JsonNode c = byId("recipient-claims-exceed-check");
    Dispute.Report report = Dispute.verifyDispute(
        c.get("opening"), c.get("disclosure"), c.get("pins"), c.get("heldReceiptHashes"), c.get("policy"), c.get("retention"), true);
    assertFalse(report.ok());
    assertEquals("unconditional", report.guarantee());
    assertNull(report.refused());
    assertEquals(List.of("recipient-claims-exceed-check", "recipient-claims-exceed-check"), sorted(report.findings()));
    assertTrue(report.warnings().isEmpty());
  }

  private static void decoderCodes(String coseHex, String want) {
    JsonNode opening = byId("dispute-accepted");
    ((ObjectNode) opening.get("opening")).put("coseHex", coseHex);
    Dispute.Verdict opened = Dispute.verifyOpening(opening.get("opening"), opening.get("pins"), opening.get("heldReceiptHashes"));
    assertFalse(opened.ok());
    assertEquals(want, opened.code(), "opening");
    JsonNode chain = byId("dispute-accepted");
    ((ObjectNode) chain.get("retention")).put("coseHex", coseHex);
    Dispute.Report report = Dispute.verifyDispute(
        chain.get("opening"), chain.get("disclosure"), chain.get("pins"), chain.get("heldReceiptHashes"), chain.get("policy"),
        chain.get("retention"), true);
    assertFalse(report.ok());
    assertEquals(want, report.refused(), "retention");
    assertEquals("conditional", report.guarantee());
    assertTrue(report.findings().isEmpty() && report.warnings().isEmpty());
  }

  @Test
  void coseProtectedHeader() {
    decoderCodes("8441a0a04040", "cose-protected-header");
  }

  @Test
  void cborEof() {
    decoderCodes("8440a04040", "cbor-eof");
  }

  @Test
  void coseSign1Types() {
    decoderCodes("84a0a0f6f6", "cose-sign1-types");
  }

  private static String padHex(String text, int length) {
    assertTrue(text.length() <= length);
    return text + "0".repeat(length - text.length());
  }

  @Test
  void disclosureHexLength() {
    int bound = 131072;
    JsonNode atClassic = byId("disclosure-accepted");
    ((ObjectNode) atClassic.get("disclosure").get("receipt")).put("coseHex", padHex(atClassic.get("disclosure").get("receipt").get("coseHex").textValue(), bound));
    assertEquals("pq-suite-mismatch", disclosureCode(atClassic));
    JsonNode overClassic = byId("disclosure-accepted");
    ((ObjectNode) overClassic.get("disclosure").get("receipt")).put("coseHex", padHex(overClassic.get("disclosure").get("receipt").get("coseHex").textValue(), bound + 1));
    assertEquals("pq-suite-mismatch", disclosureCode(overClassic));
    JsonNode atPq = byId("disclosure-accepted");
    ((ObjectNode) atPq.get("disclosure").get("receipt")).put("coseHex", "");
    ((ObjectNode) atPq.get("disclosure")).put("pqCoseHex", padHex(atPq.get("disclosure").get("pqCoseHex").textValue(), bound));
    assertEquals("pq-suite-mismatch", disclosureCode(atPq));
    JsonNode overPq = byId("disclosure-accepted");
    ((ObjectNode) overPq.get("disclosure").get("receipt")).put("coseHex", "");
    ((ObjectNode) overPq.get("disclosure")).put("pqCoseHex", padHex(overPq.get("disclosure").get("pqCoseHex").textValue(), bound + 1));
    assertEquals("pq-signature-bad", disclosureCode(overPq));
  }

  private static String disclosurePq(String suffix) {
    JsonNode c = byId("disclosure-accepted");
    ((ObjectNode) c.get("disclosure").get("receipt")).put("coseHex", "");
    ((ObjectNode) c.get("disclosure")).put("pqCoseHex", "0".repeat(131071) + suffix);
    return disclosureCode(c);
  }

  @Test
  void pqUtf16Length() {
    assertEquals("pq-suite-mismatch", disclosurePq("\u00e9"));
    assertEquals("pq-signature-bad", disclosurePq("\uD83D\uDE00"));
  }

  private static void openingAndRetention(String coseHex, String want) {
    JsonNode opening = byId("dispute-accepted");
    ((ObjectNode) opening.get("opening")).put("coseHex", coseHex);
    Dispute.Verdict opened = Dispute.verifyOpening(opening.get("opening"), opening.get("pins"), opening.get("heldReceiptHashes"));
    assertFalse(opened.ok());
    assertEquals(want, opened.code(), "opening");
    JsonNode chain = byId("dispute-accepted");
    ((ObjectNode) chain.get("retention")).put("coseHex", coseHex);
    Dispute.Report report = Dispute.verifyDispute(
        chain.get("opening"), chain.get("disclosure"), chain.get("pins"), chain.get("heldReceiptHashes"), chain.get("policy"),
        chain.get("retention"), true);
    assertFalse(report.ok());
    assertEquals(want, report.refused(), "retention");
    assertEquals("conditional", report.guarantee(), "retention guarantee");
    assertTrue(report.findings().isEmpty(), "retention findings");
    assertTrue(report.warnings().isEmpty(), "retention warnings");
  }

  @Test
  void openingAndRetentionUtf16Length() {
    openingAndRetention("\uD83D\uDE00", "hex-not-hex");
    openingAndRetention("0".repeat(131071) + "\uD83D\uDE00", "cbor-too-large");
  }
}
