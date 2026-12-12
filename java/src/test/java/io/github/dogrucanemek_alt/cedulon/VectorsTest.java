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
    for (JsonNode c : cases(f, 56)) {
      Verifier.Result r = Verifier.verifyReceipt(c.get("presented"), pin(f, c));
      check(failures, "receipts/" + c.get("id").textValue(), r.ok(), c.get("reference").get("ok").booleanValue(),
          c.get("note").textValue() + " / " + r.reason());
    }
    assertTrue(failures.isEmpty(), String.join("\n", failures));
  }

  @Test
  void checkpointVectors() throws IOException {
    JsonNode f = load("checkpoints-v1.json");
    List<JsonNode> all = cases(f, 44);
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

  @Test
  void hybridVectors() throws IOException {
    JsonNode f = load("hybrid-v1.json");
    List<Hybrid.Pair> filePairs = pairs(f.get("policy"));
    List<String> failures = new ArrayList<>();
    for (JsonNode c : cases(f, 43)) {
      // A case's own policy replaces the file's for that case.
      List<Hybrid.Pair> p = c.has("policy") ? pairs(c.get("policy")) : filePairs;
      Hybrid.Result r = Hybrid.verifyHybridReceipt(c.get("evidence"), p);
      check(failures, "hybrid/" + c.get("id").textValue(), r.ok(), c.get("reference").get("ok").booleanValue(),
          c.get("note").textValue() + " / " + r.code() + " " + r.detail());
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
    withBadFirst.add(null);
    withBadFirst.addAll(good);
    assertTrue(Hybrid.verifyHybridReceipt(hybrid.get("cases").get(0).get("evidence"), withBadFirst).ok());
    assertFalse(Hybrid.verifyHybridReceipt(hybrid.get("cases").get(0).get("evidence"), null).ok());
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
