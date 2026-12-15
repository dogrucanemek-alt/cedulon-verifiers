package io.github.dogrucanemek_alt.cedulon;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** The 116 hybrid-record cases. A changed expected object must not compare equal. */
class HybridRecordsTest {
  private static final JsonNode FILE;

  static {
    try {
      FILE = Verifier.jsonMapper().readTree(Path.of("..", "vectors", "hybrid-records-v1.json").toFile());
    } catch (IOException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  @Test
  void records() {
    Map<String, Hybrid.Pair> pins = pins();
    JsonNode cases = FILE.get("cases");
    assertEquals(116, cases.size());
    Set<String> seen = new HashSet<>();
    StringBuilder bad = new StringBuilder();
    int failures = 0;
    for (JsonNode row : cases) {
      String id = row.get("id").textValue();
      assertTrue(seen.add(id), "duplicate " + id);
      HybridRecords.Outcome got = HybridRecords.verify(row.get("kind").textValue(), row.get("evidence"), row.get("caller"), pins);
      String reason = mismatch(got, row.get("expected"));
      if (!reason.isEmpty()) {
        bad.append(id).append(": ").append(reason).append('\n');
        if (++failures >= 12) {
          break;
        }
      }
    }
    assertTrue(bad.isEmpty(), bad.toString());
    assertEquals(116, seen.size());
  }

  @Test
  void expectedIsStrict() {
    HybridRecords.Outcome accepted = new HybridRecords.Outcome(new Hybrid.Result(true, "", ""), null, false);
    ObjectNode refusedExpected = JsonNodeFactory.instance.objectNode();
    refusedExpected.put("verdict", "refused");
    refusedExpected.put("code", "pq-signature-missing");
    refusedExpected.put("detail", "pq-absent");
    assertTrue(!mismatch(accepted, refusedExpected).isEmpty());
    HybridRecords.Outcome refused = new HybridRecords.Outcome(new Hybrid.Result(false, "pq-signature-missing", "pq-absent"), null, false);
    ObjectNode acceptedExpected = JsonNodeFactory.instance.objectNode();
    acceptedExpected.put("verdict", "accepted");
    assertTrue(!mismatch(refused, acceptedExpected).isEmpty());
    ObjectNode otherCode = refusedExpected.deepCopy();
    otherCode.put("code", "pq-signature-bad");
    assertTrue(!mismatch(refused, otherCode).isEmpty());
    ObjectNode emptyDetail = refusedExpected.deepCopy();
    emptyDetail.put("detail", "");
    assertTrue(!mismatch(refused, emptyDetail).isEmpty());
    HybridRecords.Outcome report = new HybridRecords.Outcome(
        null, new Dispute.Report(true, "unconditional", "", List.of(), List.of()), true);
    ObjectNode changed = JsonNodeFactory.instance.objectNode();
    changed.put("ok", true);
    changed.put("guarantee", "conditional");
    changed.putArray("findings");
    changed.putArray("warnings");
    assertTrue(!mismatch(report, changed).isEmpty());
  }

  @Test
  void emptyDetailIsNotAMissingDetail() {
    JsonNode empty = null;
    JsonNode accepted = null;
    for (JsonNode row : FILE.get("cases")) {
      JsonNode expected = row.get("expected");
      if ("dispute-opening/neg-opener".equals(row.get("id").textValue())) {
        empty = row;
      }
      if (accepted == null
          && "accepted".equals(expected.path("verdict").asText())
          && !expected.has("detail")) {
        accepted = row;
      }
    }
    assertTrue(empty != null && empty.get("expected").has("detail") && empty.get("expected").get("detail").asText().isEmpty());
    assertTrue(accepted != null);
    Map<String, Hybrid.Pair> named = pins();
    HybridRecords.Outcome got = HybridRecords.verify(empty.get("kind").textValue(), empty.get("evidence"), empty.get("caller"), named);
    ObjectNode missing = (ObjectNode) empty.get("expected").deepCopy();
    missing.remove("detail");
    assertTrue(!mismatch(got, missing).isEmpty(), "missing detail matched an empty detail");
    HybridRecords.Outcome gotAccepted =
        HybridRecords.verify(accepted.get("kind").textValue(), accepted.get("evidence"), accepted.get("caller"), named);
    ObjectNode added = (ObjectNode) accepted.get("expected").deepCopy();
    added.put("detail", "");
    assertTrue(!mismatch(gotAccepted, added).isEmpty(), "an empty detail matched a missing detail");
  }

  @Test
  void unknownMemberOrder() throws IOException {
    JsonNode file = Verifier.jsonMapper().readTree(Path.of("..", "vectors", "hybrid-records-unknown-order.json").toFile());
    Map<String, Hybrid.Pair> named = new HashMap<>();
    Iterator<Map.Entry<String, JsonNode>> fields = file.get("pins").fields();
    while (fields.hasNext()) {
      Map.Entry<String, JsonNode> field = fields.next();
      JsonNode pin = field.getValue();
      named.put(field.getKey(), new Hybrid.Pair(pin.get("ed25519SpkiPem").textValue(), pin.get("mlDsa87SpkiPem").textValue()));
    }
    StringBuilder bad = new StringBuilder();
    for (JsonNode row : file.get("cases")) {
      HybridRecords.Outcome got = HybridRecords.verify(row.get("kind").textValue(), row.get("evidence"), row.get("caller"), named);
      String reason = mismatch(got, row.get("expected"));
      if (!reason.isEmpty()) {
        bad.append(row.get("id").textValue()).append(": ").append(reason).append('\n');
      }
    }
    assertTrue(bad.isEmpty(), bad.toString());
  }

  private static Map<String, Hybrid.Pair> pins() {
    Map<String, Hybrid.Pair> out = new HashMap<>();
    Iterator<Map.Entry<String, JsonNode>> fields = FILE.get("pins").fields();
    while (fields.hasNext()) {
      Map.Entry<String, JsonNode> field = fields.next();
      JsonNode pin = field.getValue();
      out.put(field.getKey(), new Hybrid.Pair(pin.get("ed25519SpkiPem").textValue(), pin.get("mlDsa87SpkiPem").textValue()));
    }
    return out;
  }

  private static String mismatch(HybridRecords.Outcome got, JsonNode expected) {
    if (expected.has("ok")) {
      if (!got.hasReport()) {
        Hybrid.Result result = got.result();
        return "expected a dispute report, got " + (result == null ? "" : result.code() + "/" + result.detail());
      }
      return reportMismatch(got.report(), expected);
    }
    if (got.hasReport()) {
      return "unexpected dispute report";
    }
    String verdict = expected.path("verdict").asText();
    if (!verdict.equals("accepted") && !verdict.equals("refused")) {
      return "expected verdict " + verdict;
    }
    Hybrid.Result result = got.result();
    if (result.ok() != verdict.equals("accepted")) {
      return "verdict " + verdict + ", got ok=" + result.ok() + " code=" + result.code() + " detail=" + result.detail();
    }
    String code = textField(expected, "code", result.code());
    if (!code.isEmpty()) {
      return code;
    }
    return detailField(expected, result);
  }

  /** A refusal carries detail, including an empty one. An acceptance does not. */
  private static String detailField(JsonNode expected, Hybrid.Result result) {
    boolean has = result != null && !result.ok();
    boolean present = expected.has("detail");
    String got = result == null || result.detail() == null ? "" : result.detail();
    if (present != has) {
      if (has) {
        return "detail " + got + " was not in the expected object";
      }
      String want = expected.get("detail").isNull() ? "" : expected.get("detail").asText();
      return "detail absent want " + want;
    }
    if (!present) {
      return "";
    }
    String want = expected.get("detail").isNull() ? "" : expected.get("detail").asText();
    return got.equals(want) ? "" : "detail " + got + " want " + want;
  }

  private static String textField(JsonNode expected, String key, String got) {
    if (!expected.has(key)) {
      return got == null || got.isEmpty() ? "" : key + " " + got + " was not in the expected object";
    }
    String want = expected.get(key).isNull() ? "" : expected.get(key).asText();
    String have = got == null ? "" : got;
    return have.equals(want) ? "" : key + " " + have + " want " + want;
  }

  private static String reportMismatch(Dispute.Report got, JsonNode expected) {
    if (got.ok() != expected.get("ok").booleanValue()) {
      return "ok " + got.ok() + " want " + expected.get("ok").booleanValue() + " refused " + got.refused();
    }
    if (!got.guarantee().equals(expected.get("guarantee").textValue())) {
      return "guarantee " + got.guarantee() + " want " + expected.get("guarantee").textValue();
    }
    String refused = textField(expected, "refused", got.refused());
    if (!refused.isEmpty()) {
      return refused;
    }
    String findings = listField(expected, "findings", got.findings());
    if (!findings.isEmpty()) {
      return findings;
    }
    return listField(expected, "warnings", got.warnings());
  }

  private static String listField(JsonNode expected, String key, List<String> got) {
    JsonNode raw = expected.get(key);
    if (raw == null || !raw.isArray()) {
      return "missing " + key;
    }
    List<String> want = new ArrayList<>();
    raw.forEach(item -> want.add(item.asText()));
    if (!want.equals(got)) {
      return key + " " + got + " want " + want;
    }
    return "";
  }
}
