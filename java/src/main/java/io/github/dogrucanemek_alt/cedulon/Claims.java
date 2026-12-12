package io.github.dogrucanemek_alt.cedulon;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.LinkedHashMap;
import java.util.Map;

/** Receipt and checkpoint claims, and the comparison with the claims an object is presented with. */
public final class Claims {
  private Claims() {}

  private static final String[][] RECEIPT_LABELS = {
    {"payer", "-70001"}, {"payee", "-70002"}, {"amount", "-70003"}, {"currency", "-70004"},
    {"policyHash", "-70005"}, {"manifestHash", "-70006"}, {"noManifest", "-70007"},
    {"x402PaymentRef", "-70008"}, {"timestampMs", "-70009"}, {"nonce", "-70010"},
    {"prevReceiptHash", "-70011"}, {"outcome", "-70012"},
  };

  private static final String[][] CHECKPOINT_LABELS = {
    {"epoch", "-70101"}, {"startMs", "-70102"}, {"endMs", "-70103"}, {"receiptCount", "-70104"},
    {"chainHeadHash", "-70105"}, {"totals", "-70106"}, {"prevCheckpointHash", "-70107"},
  };

  /** Whether a text is 64 lowercase hex digits. */
  public static boolean isHash(Object v) {
    return v instanceof String s && s.length() == 64 && s.chars().allMatch(c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
  }

  private static Map<String, Object> read(byte[] payload, String[][] labels) throws Refusal {
    if (!(Cbor.decode(payload) instanceof Cbor.CborMap m)) {
      throw new Refusal("cbor-not-map");
    }
    Map<String, Object> out = new LinkedHashMap<>();
    for (String[] l : labels) {
      Long label = Long.valueOf(l[1]);
      if (!m.has(label)) {
        throw new Refusal("missing-" + l[0]);
      }
      out.put(l[0], m.get(label));
    }
    return out;
  }

  /** The twelve receipt claims with their types, or why they do not verify. */
  public static Map<String, Object> decodeReceiptClaims(byte[] payload) throws Refusal {
    Map<String, Object> out = read(payload, RECEIPT_LABELS);
    for (String n : new String[] {"payer", "payee", "amount", "currency", "nonce", "outcome", "policyHash"}) {
      if (!(out.get(n) instanceof String)) {
        throw new Refusal("malformed-" + n);
      }
    }
    for (String n : new String[] {"manifestHash", "x402PaymentRef", "prevReceiptHash"}) {
      if (!(out.get(n) instanceof String) && !(out.get(n) instanceof Cbor.Null)) {
        throw new Refusal("malformed-" + n);
      }
    }
    if (!(out.get("noManifest") instanceof Boolean noManifest)) {
      throw new Refusal("malformed-noManifest");
    }
    if (!(out.get("timestampMs") instanceof Long ts) || ts < 0) {
      throw new Refusal("malformed-timestampMs");
    }
    if (noManifest != (out.get("manifestHash") instanceof Cbor.Null)) {
      throw new Refusal("no-manifest-mismatch");
    }
    String outcome = (String) out.get("outcome");
    if (!outcome.equals("settled") && !outcome.equals("aborted")) {
      throw new Refusal("malformed-outcome");
    }
    if (((String) out.get("nonce")).getBytes(java.nio.charset.StandardCharsets.UTF_8).length < 16) {
      throw new Refusal("nonce-too-short");
    }
    return out;
  }

  /** The seven checkpoint claims; a further label is ignored. */
  public static Map<String, Object> decodeCheckpointClaims(byte[] payload) throws Refusal {
    Map<String, Object> out = read(payload, CHECKPOINT_LABELS);
    for (String n : new String[] {"epoch", "startMs", "endMs", "receiptCount"}) {
      if (!(out.get(n) instanceof Long x) || x < 0) {
        throw new Refusal("malformed-" + n);
      }
    }
    for (String n : new String[] {"chainHeadHash", "prevCheckpointHash"}) {
      if (!(out.get(n) instanceof Cbor.Null) && !isHash(out.get(n))) {
        throw new Refusal("malformed-" + n);
      }
    }
    Object totals = out.get("totals");
    if (totals instanceof Cbor.CborMap t) {
      for (Cbor.Pair p : t.pairs()) {
        if (!(p.key() instanceof String) || !(p.value() instanceof String)) {
          throw new Refusal("malformed-totals");
        }
      }
    } else if (!(totals instanceof Cbor.Null)) {
      throw new Refusal("malformed-totals");
    }
    return out;
  }

  /** Whether presented JSON claims equal decoded claims: the same names, and each value equal. */
  public static boolean sameClaims(JsonNode presented, Map<String, Object> decoded) {
    if (presented == null || !presented.isObject() || presented.size() != decoded.size()) {
      return false;
    }
    for (Map.Entry<String, Object> e : decoded.entrySet()) {
      if (!presented.has(e.getKey()) || !sameValue(presented.get(e.getKey()), e.getValue())) {
        return false;
      }
    }
    return true;
  }

  private static boolean sameValue(JsonNode p, Object d) {
    if (d instanceof Cbor.Null) {
      return p.isNull();
    }
    if (d instanceof Boolean b) {
      return p.isBoolean() && p.booleanValue() == b;
    }
    if (d instanceof String s) {
      return p.isTextual() && p.textValue().equals(s);
    }
    if (d instanceof Long x) {
      return PublicValue.sameNumber(p, x);
    }
    if (d instanceof Cbor.CborMap m) {
      if (!p.isObject() || p.size() != m.pairs().size()) {
        return false;
      }
      for (Cbor.Pair pair : m.pairs()) {
        if (!(pair.key() instanceof String k) || !p.has(k) || !sameValue(p.get(k), pair.value())) {
          return false;
        }
      }
      return true;
    }
    return false;
  }
}
