package io.github.dogrucanemek_alt.cedulon;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.exc.MismatchedInputException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * The shared vectors: this verifier's verdict must equal the reference verdict on every case,
 * except the known splits, each of which must still be a split (so a fix on either side shows).
 */
class VectorsTest {
  private static final Map<String, String> KNOWN_SPLITS = Map.of(
      "checkpoints/optional-retention", "no posted draft names retentionUntilMs or disputePeriodMs",
      "checkpoints/optional-audience-public", "no posted draft names countAudience",
      "checkpoints/optional-audience-unknown-unpresented", "the reference refuses a signed label checkpoint-02 ignores",
      "checkpoints/optional-retention-unpresented", "the reference refuses a signed label checkpoint-02 ignores");

  private static final ObjectMapper JSON = Verifier.jsonMapper();

  private static JsonNode load(String name) throws IOException {
    return JSON.readTree(Path.of("..", "vectors", name).toFile());
  }

  /** The cases of a file, which must hold `expected` cases with distinct ids. */
  private static List<JsonNode> cases(JsonNode f, int expected) {
    assertTrue(f.get("cases").isArray(), "cases is not an array");
    List<JsonNode> out = new ArrayList<>();
    f.get("cases").forEach(out::add);
    assertEquals(expected, out.size(), "case count");
    Set<String> ids = new HashSet<>();
    for (JsonNode c : out) {
      assertTrue(c.get("id").isTextual(), "id is not text");
      assertTrue(c.get("reference").get("ok").isBoolean(), "reference.ok is not a boolean");
    }
    out.forEach(c -> ids.add(c.get("id").textValue()));
    assertEquals(expected, ids.size(), "case ids are not distinct");
    return out;
  }

  private static void check(List<String> failures, String id, boolean got, boolean want, String why) {
    if (KNOWN_SPLITS.containsKey(id)) {
      if (got == want) {
        failures.add(id + " is no longer a split: " + KNOWN_SPLITS.get(id));
      }
      return;
    }
    if (got != want) {
      failures.add(id + ": this verifier " + got + ", reference " + want + " (" + why + ")");
    }
  }

  private static String pin(JsonNode f, JsonNode c) {
    return f.get("keys").get(c.get("pin").textValue()).textValue();
  }

  private static List<Hybrid.Pair> pairs(JsonNode policy) {
    List<Hybrid.Pair> out = new ArrayList<>();
    policy.get("receiptPairs").forEach(p -> out.add(
        new Hybrid.Pair(p.get("ed25519Spki").textValue(), p.get("mlDsa87Spki").textValue())));
    return out;
  }

  @Test
  void receiptVectors() throws IOException {
    JsonNode f = load("receipts-v1.json");
    List<String> failures = new ArrayList<>();
    for (JsonNode c : cases(f, 155)) {
      Verifier.Result r = Verifier.verifyReceipt(c.get("presented"), pin(f, c));
      check(failures, "receipts/" + c.get("id").textValue(), r.ok(), c.get("reference").get("ok").booleanValue(),
          c.get("note").textValue() + " / " + r.reason());
    }
    assertTrue(failures.isEmpty(), String.join("\n", failures));
  }

  @Test
  void checkpointVectors() throws IOException {
    JsonNode f = load("checkpoints-v1.json");
    List<JsonNode> all = cases(f, 133);
    Set<String> ids = new HashSet<>();
    all.forEach(c -> ids.add("checkpoints/" + c.get("id").textValue()));
    assertTrue(ids.containsAll(KNOWN_SPLITS.keySet()), "a known split is not in the file");
    List<String> failures = new ArrayList<>();
    for (JsonNode c : all) {
      Verifier.Result r = Verifier.verifyCheckpoint(c.get("presented"), pin(f, c));
      check(failures, "checkpoints/" + c.get("id").textValue(), r.ok(), c.get("reference").get("ok").booleanValue(),
          c.get("note").textValue() + " / " + r.reason());
    }
    assertTrue(failures.isEmpty(), String.join("\n", failures));
  }

  /** 131071 ASCII zeros and a suffix, on the classic or the PQ half of basis-retention-ended; the codes are Cedulon 0.23.0's. */
  @Test
  void erasureHexLengthCountsUtf16Units() throws IOException {
    String[][] rows = {
      {"classic", "\u00e9", "erasure-shape"},
      {"classic", "\uD83D\uDE00", "cbor-too-large"},
      {"classic", "0", "erasure-shape"},
      {"classic", "00", "cbor-too-large"},
      {"pq", "\u00e9", "pq-signature-bad"},
      {"pq", "\uD83D\uDE00", "pq-signature-bad"},
      {"pq", "0", "pq-signature-bad"},
      {"pq", "00", "pq-signature-bad"},
    };
    for (String[] row : rows) {
      JsonNode f = load("erasure-v1.json");
      JsonNode c = null;
      for (JsonNode item : f.get("cases")) {
        if ("basis-retention-ended".equals(item.get("id").textValue())) {
          c = item;
        }
      }
      com.fasterxml.jackson.databind.node.ObjectNode evidence =
          (com.fasterxml.jackson.databind.node.ObjectNode) c.get("evidence");
      String value = "0".repeat(131071) + row[1];
      if (row[0].equals("classic")) {
        ((com.fasterxml.jackson.databind.node.ObjectNode) evidence.get("receipt")).put("coseHex", value);
      } else {
        evidence.put("pqCoseHex", value);
      }
      Erasure.Result r = Erasure.verify(evidence, f.get("keys").get("issuerPins"), f.get("policy"));
      assertEquals(row[2], r.ok() ? null : r.code(), row[0] + " " + row[1]);
    }
  }

  @Test
  void erasureVectors() throws IOException {
    JsonNode f = load("erasure-v1.json");
    List<String> failures = new ArrayList<>();
    for (JsonNode c : cases(f, 75)) {
      JsonNode pins = c.has("pins") ? c.get("pins") : f.get("keys").get("issuerPins");
      JsonNode policy = c.has("policy") ? c.get("policy") : f.get("policy");
      Erasure.Result r = Erasure.verify(c.get("evidence"), pins, policy);
      JsonNode ref = c.get("reference");
      String id = "erasure/" + c.get("id").textValue();
      String got = "this verifier: " + r.ok() + " " + r.code() + "; reference: " + ref.get("ok").booleanValue()
          + " " + ref.path("code").asText("");
      if (r.ok() != ref.get("ok").booleanValue()) {
        failures.add(id + ": " + c.get("note").textValue() + " / " + got);
      }
      if (!ref.get("ok").booleanValue() && (r.code() == null || !r.code().equals(ref.get("code").textValue()))) {
        failures.add(id + " code: " + got);
      }
    }
    assertTrue(failures.isEmpty(), String.join("\n", failures));
  }

  @Test
  void hybridVectors() throws IOException {
    JsonNode f = load("hybrid-v1.json");
    List<Hybrid.Pair> filePairs = pairs(f.get("policy"));
    List<String> failures = new ArrayList<>();
    Set<String> named = new HashSet<>();
    f.get("draftNamedDetails").forEach(d -> named.add(d.textValue()));
    assertFalse(named.isEmpty(), "the vectors name no draft details");
    for (JsonNode c : cases(f, 211)) {
      // A case's own policy replaces the file's for that case.
      JsonNode policy = c.has("policy") ? c.get("policy") : f.get("policy");
      Hybrid.Result r = Hybrid.verifyHybridReceiptJson(c.get("evidence"), policy.get("receiptPairs"));
      JsonNode ref = c.get("reference");
      String id = "hybrid/" + c.get("id").textValue();
      String got = "this verifier: " + r.code() + " " + r.detail() + "; reference: " + ref.path("code").asText("")
          + " " + ref.path("detail").asText("");
      check(failures, id, r.ok(), ref.get("ok").booleanValue(), c.get("note").textValue() + " / " + got);
      if (ref.get("ok").booleanValue()) {
        continue;
      }
      // The first failing step: the code always, the detail when pq-hybrid-01 names it.
      if (!r.code().equals(ref.get("code").textValue())) {
        failures.add(id + " code: " + got);
      }
      if (named.contains(ref.get("detail").textValue()) && !r.detail().equals(ref.get("detail").textValue())) {
        failures.add(id + " detail: " + got);
      }
    }
    assertTrue(failures.isEmpty(), String.join("\n", failures));
  }

  /**
   * A pin whose canonical Ed25519 envelope carries 32 octets that are not a point (y above the
   * field prime) is refused by every public method, never thrown out of it; a valid pair after it
   * is still found.
   */
  @Test
  void invalidEd25519PointIsRefusedNotThrown() throws IOException {
    byte[] der = Arrays.copyOf(PublicValue.ED25519_PREFIX, 44);
    Arrays.fill(der, 12, 43, (byte) 0xff);
    der[43] = 0x7f;
    String bad = "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(der) + "\n-----END PUBLIC KEY-----\n";
    JsonNode receipts = load("receipts-v1.json");
    JsonNode honest = receipts.get("cases").get(0).get("presented");
    assertFalse(Verifier.verifyReceipt(honest, bad).ok());
    JsonNode checkpoints = load("checkpoints-v1.json");
    assertFalse(Verifier.verifyCheckpoint(checkpoints.get("cases").get(0).get("presented"), bad).ok());
    JsonNode hybrid = load("hybrid-v1.json");
    List<Hybrid.Pair> good = pairs(hybrid.get("policy"));
    List<Hybrid.Pair> withBadFirst = new ArrayList<>();
    withBadFirst.add(new Hybrid.Pair(bad, good.get(0).mlDsa87Spki()));
    withBadFirst.addAll(good);
    JsonNode honest0 = hybrid.get("cases").get(0).get("evidence");
    assertTrue(Hybrid.verifyHybridReceipt(honest0, withBadFirst).ok());
    // Alone, that pair holds no key the evidence names: a refusal by kid, not a throw.
    assertEquals("kid",
        Hybrid.verifyHybridReceipt(honest0, List.of(new Hybrid.Pair(bad, good.get(0).mlDsa87Spki()))).detail());
    // A null entry or a missing list is a refusal of the policy (pq-hybrid-01, Policy).
    List<Hybrid.Pair> withNull = new ArrayList<>(good);
    withNull.add(null);
    assertEquals("hybrid-pin-invalid", Hybrid.verifyHybridReceipt(honest0, withNull).code());
    assertEquals("pair-missing", Hybrid.verifyHybridReceipt(honest0, null).detail());
    assertEquals("pair-missing", Hybrid.verifyHybridReceiptJson(honest0, null).detail());
  }

  /**
   * A wrapper version written as 1. and 1001 zeros is the number 1, so the honest evidence still
   * verifies. Jackson's default mapper stops at 1000 digits; the verifier's mapper reads it.
   */
  @Test
  void longNumberIsReadByTheVerifierMapper() throws IOException {
    JsonNode hybrid = load("hybrid-v1.json");
    String honest = JSON.writeValueAsString(hybrid.get("cases").get(0).get("evidence"));
    assertEquals(1, honest.split("\"hybrid\":1,", -1).length - 1, "the wrapper version is not written as 1");
    String text = honest.replace("\"hybrid\":1,", "\"hybrid\":1." + "0".repeat(1001) + ",");
    assertTrue(text.length() <= Verifier.MAX_FILE_BYTES, "the test file is over the draft's limit");
    assertThrows(StreamConstraintsException.class, () -> new ObjectMapper().readTree(text));
    JsonNode evidence = Verifier.jsonMapper().readTree(text);
    assertTrue(Hybrid.verifyHybridReceipt(evidence, pairs(hybrid.get("policy"))).ok());

    // A member the verifier does not read, named with 60000 characters: Jackson's default stops at 50000.
    JsonNode receipts = load("receipts-v1.json");
    JsonNode first = receipts.get("cases").get(0);
    String named = "{\"" + "n".repeat(60000) + "\":0," + JSON.writeValueAsString(first.get("presented")).substring(1);
    assertThrows(StreamConstraintsException.class, () -> new ObjectMapper().readTree(named));
    assertTrue(Verifier.verifyReceipt(Verifier.jsonMapper().readTree(named), pin(receipts, first)).ok());

    // A file is one JSON text: Jackson's default reads the first value and ignores the rest.
    String two = JSON.writeValueAsString(first.get("presented")) + " {}";
    assertTrue(new ObjectMapper().readTree(two).isObject());
    assertThrows(MismatchedInputException.class, () -> Verifier.jsonMapper().readTree(two));
  }

  /** The deterministic decoder reaches the reference decoder's result on every raw input. */
  @Test
  void cborVectors() throws IOException {
    JsonNode f = load("cbor-v1.json");
    assertTrue(f.get("cases").size() > 0, "no cbor cases");
    List<String> failures = new ArrayList<>();
    for (JsonNode c : f.get("cases")) {
      String got = null;
      try {
        Cbor.decode(java.util.HexFormat.of().parseHex(c.get("hex").textValue()));
      } catch (Refusal r) {
        got = r.getMessage();
      }
      JsonNode ref = c.get("reference");
      boolean ok = ref.get("ok").booleanValue();
      if ((got == null) != ok || (!ok && !got.equals(ref.get("name").textValue()))) {
        failures.add("cbor/" + c.get("id").textValue() + ": this decoder " + got + ", reference " + ref);
      }
    }
    assertTrue(failures.isEmpty(), String.join("\n", failures));
  }

  /** A protected header key of a type that is neither an integer nor text is not a profile label. */
  @Test
  void labelsWithinRefusesOtherKeyTypes() {
    for (Object key : List.of(new Cbor.Bytes(new byte[] {0}), List.of(1L), new Cbor.CborMap(List.of()), true,
        Cbor.Null.INSTANCE)) {
      Cbor.CborMap h = new Cbor.CborMap(List.of(new Cbor.Pair(1L, -50L), new Cbor.Pair(key, 1L)));
      assertFalse(Hybrid.labelsWithin(h, Set.of(1L), Set.of("cedulon-pair")), "key " + key + " was accepted");
    }
    Cbor.CborMap own = new Cbor.CborMap(List.of(new Cbor.Pair(1L, -50L), new Cbor.Pair("cedulon-pair", List.of())));
    assertTrue(Hybrid.labelsWithin(own, Set.of(1L), Set.of("cedulon-pair")), "the profile's own labels were refused");
  }
}
