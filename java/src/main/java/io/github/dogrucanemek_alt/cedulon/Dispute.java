package io.github.dogrucanemek_alt.cedulon;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Dispute opening, disclosure record, and recipient retention.
 *
 * <p>The opening and the retention statement are COSE_Sign1 messages. The disclosure record is a
 * hybrid COSE_Sign1 in the receipt slot. Content types are {@code application/cedulon-dispute-opening},
 * {@code application/cedulon-disclosure-record} and {@code application/cedulon-recipient-retention}.
 * Trust is the caller's pins and the configured receipt pair, not a key carried in the evidence.
 *
 * <p>An opening or a disclosure returns ok and, when refused, a code. A dispute returns the report.
 * Hex-length checks on this path use {@link String#length()}, which counts UTF-16 code units.
 */
public final class Dispute {
  private Dispute() {}

  /** Whether an opening or a disclosure was accepted. {@code code} is null when {@code ok} is true. */
  public record Verdict(boolean ok, String code) {}

  /** The dispute report. {@code refused} is null when no later check refuses the chain. */
  public record Report(
      boolean ok, String guarantee, String refused, List<String> findings, List<String> warnings) {}

  /**
   * A disclosure record that verified: its recipient, its hash, the receipt hashes it lists in its
   * order, and the receipt pair whose two signatures verified it. Only {@link
   * #verifyDisclosureWithPair} makes one, so a sealed disclosure is opened against these values and
   * not against values the caller states.
   */
  public static final class VerifiedRecord {
    private final String recipient;
    private final String recordHash;
    private final List<String> receiptHashes;
    private final byte[] ed25519Spki;
    private final byte[] mlDsa87Spki;

    private VerifiedRecord(VerifiedDisclosure verified) {
      this.recipient = verified.claims.recipient;
      this.recordHash = verified.digest;
      this.receiptHashes = List.copyOf(verified.claims.hashes);
      this.ed25519Spki = verified.pair[0].clone();
      this.mlDsa87Spki = verified.pair[1].clone();
    }

    /** The recipient's key thumbprint, lowercase hex. */
    public String recipient() {
      return recipient;
    }

    /** SHA-256 of the record's classic COSE_Sign1, lowercase hex. */
    public String recordHash() {
      return recordHash;
    }

    /** The receipt hashes the record lists, in its order. */
    public List<String> receiptHashes() {
      return receiptHashes;
    }

    /** The SPKI DER of the Ed25519 key that verified the record. */
    public byte[] ed25519Spki() {
      return ed25519Spki.clone();
    }

    /** The SPKI DER of the ML-DSA-87 key that verified the record. */
    public byte[] mlDsa87Spki() {
      return mlDsa87Spki.clone();
    }
  }

  /** A disclosure record's verdict. {@code record} is null and {@code code} names the refusal when refused. */
  public record Disclosed(boolean ok, String code, VerifiedRecord record) {}

  private static final String CTY_OPENING = "application/cedulon-dispute-opening";
  private static final String CTY_DISCLOSURE = "application/cedulon-disclosure-record";
  private static final String CTY_RETENTION = "application/cedulon-recipient-retention";
  private static final long[] OPENING_LABELS = {-70601L, -70602L, -70603L, -70604L, -70605L, -70606L};
  private static final long[] DISCLOSURE_LABELS = {-70701L, -70702L, -70703L, -70704L, -70705L, -70706L, -70707L};
  private static final long[] RETENTION_LABELS = {-70801L, -70802L, -70803L, -70804L, -70805L, -70806L};
  private static final int MAX_ROWS = 256;
  private static final int MAX_NAMES = 32;
  private static final Pattern HASH = Pattern.compile("[0-9a-f]{64}");
  private static final Pattern CLAIM_NAME = Pattern.compile("[A-Za-z][A-Za-z0-9]{0,63}");
  private static final Set<String> STRUCTURAL =
      Set.of("policyHash", "manifestHash", "noManifest", "timestampMs", "nonce", "prevReceiptHash", "outcome");
  private static final Set<String> BOUND = Set.of("retention-until-exceeded", "retention-claim-undisclosed");
  private static final Map<String, List<String>> CHECKS = checks();

  record Row(String hash, List<String> names) {}

  record OpeningClaims(
      String id, List<String> hashes, String opener, List<String> parties, List<Row> rows, List<String> checks) {}

  record DisclosureClaims(
      String id,
      String recipient,
      List<String> hashes,
      List<Row> rows,
      long created,
      long until,
      String openingHash) {}

  record RetentionClaims(
      String thumb, String id, List<String> names, long until, List<String> checks, String digest) {}

  private record Roots(List<String> issuer, List<String> payee, List<String> arbiter) {}

  private record VerifiedOpening(OpeningClaims claims, String digest) {}

  /** A verified record; {@code pair} is the receipt pair, Ed25519 then ML-DSA-87 SPKI DER, that verified it. */
  private record VerifiedDisclosure(
      DisclosureClaims claims, OpeningClaims opening, byte[] cose, String digest, byte[][] pair) {}

  private record Stated(boolean ok, String code, RetentionClaims claims) {}

  /** The control table: each check and the claim names it reads. 39 rows. */
  public static Map<String, List<String>> checkClaims() {
    return CHECKS;
  }

  /** {@code ok}, {@code unknown-check}, or {@code dispute-shape}. */
  public static String checkName(String name) {
    if (name == null || !textOk(name, 64)) {
      return "dispute-shape";
    }
    return CHECKS.containsKey(name) ? "ok" : "unknown-check";
  }

  /** The first of {@code structural-claim}, {@code claim-not-requested}, {@code claim-outside-check}. */
  public static String claimRefusal(String name, List<String> requested, List<String> checks) {
    if (STRUCTURAL.contains(name)) {
      return "structural-claim";
    }
    if (requested == null || !requested.contains(name)) {
      return "claim-not-requested";
    }
    if (!readable(checks).contains(name)) {
      return "claim-outside-check";
    }
    return null;
  }

  /** Verifies a dispute opening under the pins and the held receipt hashes. */
  public static Verdict verifyOpening(JsonNode opening, JsonNode pins, JsonNode heldReceiptHashes) {
    try {
      openingOf(opening, pins, heldReceiptHashes);
      return new Verdict(true, null);
    } catch (Refusal refusal) {
      return new Verdict(false, refusal.getMessage());
    }
  }

  /** Verifies a disclosure record against its opening, the policy, the pins and the held hashes. */
  public static Verdict verifyDisclosure(
      JsonNode record, JsonNode opening, JsonNode policy, JsonNode pins, JsonNode heldReceiptHashes) {
    try {
      disclosureOf(record, opening, policy, pins, heldReceiptHashes);
      return new Verdict(true, null);
    } catch (Refusal refusal) {
      return new Verdict(false, refusal.getMessage());
    }
  }

  /**
   * Verifies a disclosure record as {@link #verifyDisclosure} does and, when accepted, returns the
   * record with the receipt pair that verified it.
   */
  public static Disclosed verifyDisclosureWithPair(
      JsonNode record, JsonNode opening, JsonNode policy, JsonNode pins, JsonNode heldReceiptHashes) {
    try {
      return new Disclosed(true, null, new VerifiedRecord(disclosureOf(record, opening, policy, pins, heldReceiptHashes)));
    } catch (Refusal refusal) {
      return new Disclosed(false, refusal.getMessage(), null);
    }
  }

  /**
   * Verifies a dispute chain. {@code present} false means the recipient stated no retention. A
   * present null is a present null.
   */
  public static Report verifyDispute(
      JsonNode opening,
      JsonNode disclosure,
      JsonNode pins,
      JsonNode heldReceiptHashes,
      JsonNode policy,
      JsonNode retention,
      boolean present) {
    try {
      VerifiedDisclosure disclosed = disclosureOf(disclosure, opening, policy, pins, heldReceiptHashes);
      if (!present) {
        return new Report(true, "conditional", null, List.of(), List.of("recipient-retention-unstated"));
      }
      Stated stated = retentionStated(retention, disclosed);
      if (!stated.ok && (!BOUND.contains(stated.code) || stated.claims == null)) {
        return refused(stated.code);
      }
      if (stated.claims == null) {
        return refused("dispute-shape");
      }
      List<String> known = readable(disclosed.opening.checks);
      List<String> findings = new ArrayList<>();
      for (String name : stated.claims.names) {
        if (!known.contains(name)) {
          findings.add("recipient-claims-exceed-check");
        }
      }
      if (!findings.isEmpty()) {
        return new Report(false, "unconditional", null, findings, List.of());
      }
      if (!stated.ok) {
        return refused(stated.code);
      }
      Set<String> opened = new HashSet<>(disclosed.opening.checks);
      for (String check : stated.claims.checks) {
        if (!opened.contains(check)) {
          return refused("retention-check-not-opened");
        }
      }
      return new Report(true, "unconditional", null, List.of(), List.of());
    } catch (Refusal refusal) {
      return refused(refusal.getMessage());
    }
  }

  private static Map<String, List<String>> checks() {
    LinkedHashMap<String, List<String>> map = new LinkedHashMap<>();
    add(map, "chain");
    add(map, "window");
    add(map, "count");
    add(map, "totals", "amount", "currency");
    add(map, "checkpoint-head");
    add(map, "checkpoint-chain");
    add(map, "equivocation");
    add(map, "manifest-terms", "amount", "currency", "payee");
    add(map, "manifest-cover");
    add(map, "manifest-pin");
    add(map, "manifest-body");
    add(map, "hash-grammar");
    add(map, "ref-sieve", "x402PaymentRef");
    add(map, "boundary", "amount", "currency", "x402PaymentRef");
    add(map, "duplicate-ref", "x402PaymentRef");
    add(map, "duplicate-nonce", "x402PaymentRef");
    add(map, "step-8-match", "amount", "currency", "x402PaymentRef");
    add(map, "step-8-completeness", "x402PaymentRef");
    add(map, "repeated-ref", "amount", "currency", "x402PaymentRef");
    add(map, "beneficiary", "payee");
    add(map, "counterparty-unbound");
    add(map, "countersign", "payee");
    add(map, "delivery");
    add(map, "aborted");
    add(map, "extract-rows");
    add(map, "extract-signature");
    add(map, "extract-scope");
    add(map, "issuer-pin");
    add(map, "retention-audience");
    add(map, "checkpoint-time-anchor");
    add(map, "extract-time-anchor");
    add(map, "witness");
    add(map, "receipt-payload", "amount", "currency", "payee", "payer", "x402PaymentRef");
    add(map, "decision-match");
    add(map, "decision-expects-row");
    add(map, "decision-duplicate-ref");
    add(map, "decision-aggregate");
    add(map, "decision-chain");
    add(map, "decision-window");
    return Collections.unmodifiableMap(map);
  }

  private static void add(Map<String, List<String>> map, String name, String... claims) {
    map.put(name, List.of(claims));
  }

  static Report refused(String code) {
    return new Report(false, "conditional", code, List.of(), List.of());
  }

  static List<String> readable(List<String> checks) {
    List<String> out = new ArrayList<>();
    if (checks == null) {
      return out;
    }
    for (String name : checks) {
      List<String> row = CHECKS.get(name);
      if (row == null) {
        continue;
      }
      for (String claim : row) {
        if (!out.contains(claim)) {
          out.add(claim);
        }
      }
    }
    return out;
  }

  private static boolean textOk(String value, int limit) {
    int units = value.length();
    if (units < 1 || units > limit) {
      return false;
    }
    int i = 0;
    while (i < value.length()) {
      int cp = value.codePointAt(i);
      if (cp < 0x20 || cp == 0x7F || (cp >= 0xD800 && cp <= 0xDFFF)) {
        return false;
      }
      i += Character.charCount(cp);
    }
    return true;
  }

  private static boolean isHash(String value) {
    return value != null && HASH.matcher(value).matches();
  }

  static boolean sameHash(String left, String right) {
    return isHash(left) && isHash(right) && left.equals(right);
  }

  static String thumb(String pem) {
    byte[] der = PublicValue.spkiDer(pem);
    return der == null ? null : Cose.objectHash(der);
  }

  private static List<String> pinList(JsonNode value) {
    if (value != null && value.isTextual()) {
      return List.of(value.textValue());
    }
    if (value == null || !value.isArray()) {
      return null;
    }
    List<String> out = new ArrayList<>();
    for (JsonNode item : value) {
      if (!item.isTextual()) {
        return null;
      }
      out.add(item.textValue());
    }
    return out;
  }

  private static Roots roots(JsonNode pins) throws Refusal {
    if (pins == null || !pins.isObject() || !pins.has("issuerRootPem") || !pins.has("payeeRootPem") || !pins.has("arbiterPem")) {
      throw new Refusal("dispute-shape");
    }
    List<String> issuer = pinList(pins.get("issuerRootPem"));
    List<String> payee = pinList(pins.get("payeeRootPem"));
    List<String> arbiter = pinList(pins.get("arbiterPem"));
    if (issuer == null || payee == null || arbiter == null) {
      throw new Refusal("dispute-shape");
    }
    return new Roots(issuer, payee, arbiter);
  }

  private static List<String> heldList(JsonNode value) throws Refusal {
    if (value == null || !value.isArray()) {
      throw new Refusal("dispute-shape");
    }
    List<String> out = new ArrayList<>();
    for (JsonNode item : value) {
      if (!item.isTextual()) {
        throw new Refusal("dispute-shape");
      }
      out.add(item.textValue());
    }
    return out;
  }

  private static List<String> strings(JsonNode value, int low, int high) {
    if (value == null || !value.isArray() || value.size() < low || value.size() > high) {
      return null;
    }
    List<String> out = new ArrayList<>();
    for (JsonNode item : value) {
      if (!item.isTextual()) {
        return null;
      }
      out.add(item.textValue());
    }
    return out;
  }

  private static List<String> sortedUnique(List<String> raw, boolean ordered) throws Refusal {
    List<String> sorted = new ArrayList<>(raw);
    Collections.sort(sorted);
    for (int i = 1; i < sorted.size(); i++) {
      if (sorted.get(i).equals(sorted.get(i - 1))) {
        throw new Refusal("dispute-shape");
      }
    }
    if (ordered && !raw.equals(sorted)) {
      throw new Refusal("dispute-shape");
    }
    return ordered ? List.copyOf(raw) : sorted;
  }

  private static String disputeId(JsonNode value, boolean allowEmpty) throws Refusal {
    if (value != null && value.isTextual()) {
      String text = value.textValue();
      if (text.isEmpty()) {
        if (allowEmpty) {
          return "";
        }
        throw new Refusal("missing-dispute-id");
      }
      if (!textOk(text, 256)) {
        throw new Refusal("dispute-shape");
      }
      return text;
    }
    throw new Refusal("missing-dispute-id");
  }

  private static List<String> hashList(JsonNode value, boolean ordered) throws Refusal {
    List<String> raw = strings(value, 1, MAX_ROWS);
    if (raw == null) {
      throw new Refusal("dispute-shape");
    }
    for (String item : raw) {
      if (!isHash(item)) {
        throw new Refusal("malformed-receipt-hash");
      }
    }
    return sortedUnique(raw, ordered);
  }

  private static List<String> thumbs(JsonNode value, boolean allowEmpty, boolean ordered) throws Refusal {
    if (value == null || !value.isArray()) {
      throw new Refusal("dispute-shape");
    }
    if (value.isEmpty() && allowEmpty) {
      return List.of();
    }
    List<String> raw = strings(value, 1, MAX_ROWS);
    if (raw == null) {
      throw new Refusal("dispute-shape");
    }
    for (String item : raw) {
      if (!isHash(item)) {
        throw new Refusal("malformed-thumbprint");
      }
    }
    return sortedUnique(raw, ordered);
  }

  private static List<String> names(JsonNode value, boolean ordered) throws Refusal {
    if (value == null || !value.isArray() || value.size() > MAX_NAMES) {
      throw new Refusal("dispute-shape");
    }
    List<String> raw = new ArrayList<>();
    for (JsonNode item : value) {
      if (!item.isTextual() || !CLAIM_NAME.matcher(item.textValue()).matches()) {
        throw new Refusal("dispute-shape");
      }
      raw.add(item.textValue());
    }
    return sortedUnique(raw, ordered);
  }

  private static List<String> checks(JsonNode value, boolean ordered) throws Refusal {
    if (value == null || !value.isArray() || value.size() > MAX_ROWS) {
      throw new Refusal("dispute-shape");
    }
    List<String> raw = new ArrayList<>();
    for (JsonNode item : value) {
      if (!item.isTextual() || !textOk(item.textValue(), 64)) {
        throw new Refusal("dispute-shape");
      }
      if (!CHECKS.containsKey(item.textValue())) {
        throw new Refusal("unknown-check");
      }
      raw.add(item.textValue());
    }
    return sortedUnique(raw, ordered);
  }

  private static List<Row> rows(JsonNode value, List<String> hashes, boolean ordered) throws Refusal {
    if (value == null || !value.isArray() || value.size() != hashes.size()) {
      throw new Refusal("dispute-shape");
    }
    List<Row> out = new ArrayList<>();
    for (JsonNode item : value) {
      if (item == null || !item.isObject()) {
        throw new Refusal("dispute-shape");
      }
      JsonNode digest = item.get("receiptHash");
      if (digest == null || !digest.isTextual()) {
        throw new Refusal("dispute-shape");
      }
      if (!isHash(digest.textValue())) {
        throw new Refusal("malformed-receipt-hash");
      }
      out.add(new Row(digest.textValue(), names(item.get("claims"), ordered)));
    }
    List<Row> sorted = new ArrayList<>(out);
    sorted.sort(Dispute::compareRows);
    for (int i = 1; i < sorted.size(); i++) {
      if (sorted.get(i).hash.equals(sorted.get(i - 1).hash)) {
        throw new Refusal("dispute-shape");
      }
    }
    if (ordered && !out.equals(sorted)) {
      throw new Refusal("dispute-shape");
    }
    Set<String> seen = new HashSet<>();
    for (Row row : sorted) {
      seen.add(row.hash);
    }
    for (String digest : hashes) {
      if (!seen.contains(digest)) {
        throw new Refusal("dispute-shape");
      }
    }
    return ordered ? out : sorted;
  }

  private static int compareRows(Row left, Row right) {
    int hash = left.hash.compareTo(right.hash);
    if (hash != 0) {
      return hash;
    }
    int n = Math.min(left.names.size(), right.names.size());
    for (int i = 0; i < n; i++) {
      int name = left.names.get(i).compareTo(right.names.get(i));
      if (name != 0) {
        return name;
      }
    }
    return Integer.compare(left.names.size(), right.names.size());
  }

  static OpeningClaims normalizeOpening(JsonNode value, boolean ordered) throws Refusal {
    if (value == null || !value.isObject()) {
      throw new Refusal("dispute-shape");
    }
    String id = disputeId(value.get("disputeId"), false);
    List<String> hashes = hashList(value.get("receiptHashes"), ordered);
    JsonNode opener = value.get("opener");
    if (opener == null || !opener.isTextual() || !isHash(opener.textValue())) {
      throw new Refusal("malformed-thumbprint");
    }
    return new OpeningClaims(
        id,
        hashes,
        opener.textValue(),
        thumbs(value.get("parties"), true, ordered),
        rows(value.get("claims"), hashes, ordered),
        checks(value.get("checks"), ordered));
  }

  static DisclosureClaims normalizeDisclosure(JsonNode value, boolean ordered, boolean allowEmpty) throws Refusal {
    if (value == null || !value.isObject()) {
      throw new Refusal("dispute-shape");
    }
    String id = disputeId(value.get("disputeId"), allowEmpty);
    JsonNode recipient = value.get("recipient");
    if (recipient == null || !recipient.isTextual() || !isHash(recipient.textValue())) {
      throw new Refusal("malformed-thumbprint");
    }
    List<String> hashes = hashList(value.get("receiptHashes"), ordered);
    Long created = Erasure.asUint(value.get("createdMs"));
    Long until = Erasure.asUint(value.get("retentionUntilMs"));
    JsonNode openingHash = value.get("openingHash");
    if (created == null || until == null || openingHash == null || !openingHash.isTextual() || !isHash(openingHash.textValue())) {
      throw new Refusal("dispute-shape");
    }
    return new DisclosureClaims(
        id, recipient.textValue(), hashes, rows(value.get("claims"), hashes, ordered), created, until, openingHash.textValue());
  }

  static RetentionClaims normalizeRetention(JsonNode value, boolean ordered) throws Refusal {
    if (value == null || !value.isObject()) {
      throw new Refusal("dispute-shape");
    }
    JsonNode thumb = value.get("thumbprint");
    if (thumb == null || !thumb.isTextual() || !isHash(thumb.textValue())) {
      throw new Refusal("malformed-thumbprint");
    }
    String id = disputeId(value.get("disputeId"), false);
    Long until = Erasure.asUint(value.get("retentionUntilMs"));
    JsonNode digest = value.get("disclosureHash");
    if (until == null || digest == null || !digest.isTextual() || !isHash(digest.textValue())) {
      throw new Refusal("dispute-shape");
    }
    return new RetentionClaims(
        thumb.textValue(), id, names(value.get("claims"), ordered), until, checks(value.get("checks"), ordered), digest.textValue());
  }

  private static Cbor.CborMap mapOf(byte[] payload) throws Refusal {
    try {
      Object decoded = Cbor.decode(payload);
      if (decoded instanceof Cbor.CborMap map) {
        return map;
      }
    } catch (Refusal refusal) {
      throw new Refusal("dispute-shape");
    }
    throw new Refusal("dispute-shape");
  }

  private static boolean exactLabels(Cbor.CborMap map, long[] labels) {
    if (map.pairs().size() != labels.length) {
      return false;
    }
    Set<Long> want = new HashSet<>();
    for (long label : labels) {
      want.add(label);
    }
    for (Cbor.Pair pair : map.pairs()) {
      if (!(pair.key() instanceof Long key) || !want.contains(key)) {
        return false;
      }
    }
    return true;
  }

  private static List<String> textList(Object value) {
    if (!(value instanceof List<?> items)) {
      return null;
    }
    List<String> out = new ArrayList<>();
    for (Object item : items) {
      if (!(item instanceof String text)) {
        return null;
      }
      out.add(text);
    }
    return out;
  }

  private static ArrayNode textArray(List<String> items) {
    ArrayNode node = JsonNodeFactory.instance.arrayNode();
    for (String item : items) {
      node.add(item);
    }
    return node;
  }

  private static ArrayNode rowArray(Object value) {
    if (!(value instanceof List<?> items)) {
      return null;
    }
    ArrayNode rows = JsonNodeFactory.instance.arrayNode();
    for (Object item : items) {
      if (!(item instanceof List<?> pair) || pair.size() != 2 || !(pair.get(0) instanceof String digest)) {
        return null;
      }
      List<String> names = textList(pair.get(1));
      if (names == null) {
        return null;
      }
      ObjectNode row = JsonNodeFactory.instance.objectNode();
      row.put("receiptHash", digest);
      row.set("claims", textArray(names));
      rows.add(row);
    }
    return rows;
  }

  static OpeningClaims openingPayload(byte[] payload) throws Refusal {
    Cbor.CborMap decoded = mapOf(payload);
    if (!(decoded.get(OPENING_LABELS[0]) instanceof String ident) || ident.isEmpty()) {
      throw new Refusal("missing-dispute-id");
    }
    if (!exactLabels(decoded, OPENING_LABELS)) {
      throw new Refusal("dispute-shape");
    }
    List<String> hashes = textList(decoded.get(OPENING_LABELS[1]));
    if (!(decoded.get(OPENING_LABELS[2]) instanceof String opener) || hashes == null) {
      throw new Refusal("dispute-shape");
    }
    List<String> parties = textList(decoded.get(OPENING_LABELS[3]));
    ArrayNode rows = rowArray(decoded.get(OPENING_LABELS[4]));
    List<String> checks = textList(decoded.get(OPENING_LABELS[5]));
    if (parties == null || rows == null || checks == null) {
      throw new Refusal("dispute-shape");
    }
    ObjectNode node = JsonNodeFactory.instance.objectNode();
    node.put("disputeId", ident);
    node.set("receiptHashes", textArray(hashes));
    node.put("opener", opener);
    node.set("parties", textArray(parties));
    node.set("claims", rows);
    node.set("checks", textArray(checks));
    return normalizeOpening(node, true);
  }

  static DisclosureClaims disclosurePayload(byte[] payload, boolean allowEmpty) throws Refusal {
    Cbor.CborMap decoded = mapOf(payload);
    if (!(decoded.get(DISCLOSURE_LABELS[0]) instanceof String ident)) {
      throw new Refusal("missing-dispute-id");
    }
    if (ident.isEmpty() && !allowEmpty) {
      throw new Refusal("missing-dispute-id");
    }
    if (!exactLabels(decoded, DISCLOSURE_LABELS)) {
      throw new Refusal("dispute-shape");
    }
    if (!(decoded.get(DISCLOSURE_LABELS[1]) instanceof String recipient)) {
      throw new Refusal("dispute-shape");
    }
    List<String> hashes = textList(decoded.get(DISCLOSURE_LABELS[2]));
    ArrayNode rows = rowArray(decoded.get(DISCLOSURE_LABELS[3]));
    if (!(decoded.get(DISCLOSURE_LABELS[4]) instanceof Long created) || !(decoded.get(DISCLOSURE_LABELS[5]) instanceof Long until)) {
      throw new Refusal("dispute-shape");
    }
    if (!(decoded.get(DISCLOSURE_LABELS[6]) instanceof String openingHash) || hashes == null || rows == null) {
      throw new Refusal("dispute-shape");
    }
    ObjectNode node = JsonNodeFactory.instance.objectNode();
    node.put("disputeId", ident);
    node.put("recipient", recipient);
    node.set("receiptHashes", textArray(hashes));
    node.set("claims", rows);
    node.put("createdMs", created);
    node.put("retentionUntilMs", until);
    node.put("openingHash", openingHash);
    return normalizeDisclosure(node, true, allowEmpty);
  }

  static RetentionClaims retentionPayload(byte[] payload) throws Refusal {
    Cbor.CborMap decoded = mapOf(payload);
    if (!(decoded.get(RETENTION_LABELS[1]) instanceof String ident) || ident.isEmpty()) {
      throw new Refusal("retention-dispute-mismatch");
    }
    if (!exactLabels(decoded, RETENTION_LABELS)) {
      throw new Refusal("dispute-shape");
    }
    if (!(decoded.get(RETENTION_LABELS[0]) instanceof String thumb)) {
      throw new Refusal("dispute-shape");
    }
    List<String> names = textList(decoded.get(RETENTION_LABELS[2]));
    if (!(decoded.get(RETENTION_LABELS[3]) instanceof Long until)) {
      throw new Refusal("dispute-shape");
    }
    List<String> checks = textList(decoded.get(RETENTION_LABELS[4]));
    if (!(decoded.get(RETENTION_LABELS[5]) instanceof String digest) || names == null || checks == null) {
      throw new Refusal("dispute-shape");
    }
    ObjectNode node = JsonNodeFactory.instance.objectNode();
    node.put("thumbprint", thumb);
    node.put("disputeId", ident);
    node.set("claims", textArray(names));
    node.put("retentionUntilMs", until);
    node.set("checks", textArray(checks));
    node.put("disclosureHash", digest);
    return normalizeRetention(node, true);
  }

  private static VerifiedOpening openingOf(JsonNode opening, JsonNode pins, JsonNode heldReceiptHashes) throws Refusal {
    Roots groups = roots(pins);
    List<String> held = heldList(heldReceiptHashes);
    if (opening == null || !opening.isObject()) {
      throw new Refusal("dispute-shape");
    }
    JsonNode cose = opening.get("coseHex");
    JsonNode claims = opening.get("claims");
    if (cose == null || !cose.isTextual() || claims == null || !claims.isObject()) {
      throw new Refusal("dispute-shape");
    }
    Cose.Sign1 opened = Erasure.readClassic(cose, CTY_OPENING, "dispute-shape", true);
    OpeningClaims signed = openingPayload(opened.payload());
    OpeningClaims presented = null;
    try {
      presented = normalizeOpening(claims, true);
    } catch (Refusal refusal) {
      presented = null;
    }
    if (!signed.equals(presented)) {
      throw new Refusal("dispute-shape");
    }
    String signer = null;
    for (List<String> group : List.of(groups.issuer, groups.payee, groups.arbiter)) {
      for (String pem : group) {
        if (Erasure.classicOk(opened, pem, CTY_OPENING)) {
          signer = pem;
          break;
        }
      }
      if (signer != null) {
        break;
      }
    }
    if (signer == null) {
      throw new Refusal("unpinned-signer");
    }
    String thumb = thumb(signer);
    if (thumb == null) {
      throw new Refusal("dispute-shape");
    }
    if (!thumb.equals(signed.opener)) {
      throw new Refusal("opener-mismatch");
    }
    Set<String> heldSet = new HashSet<>(held);
    for (String digest : signed.hashes) {
      if (!heldSet.contains(digest)) {
        throw new Refusal("receipt-unheld");
      }
    }
    return new VerifiedOpening(signed, Cose.objectHash(Cose.hexBytes(cose)));
  }

  static Set<String> allowed(OpeningClaims opening, List<String> arbiter) {
    Set<String> allowed = new HashSet<>(opening.parties);
    allowed.add(opening.opener);
    for (String pem : arbiter) {
      String thumb = thumb(pem);
      if (thumb != null) {
        allowed.add(thumb);
      }
    }
    return allowed;
  }

  private static boolean missing(JsonNode node, String... keys) {
    for (String key : keys) {
      if (node == null || !node.has(key)) {
        return true;
      }
    }
    return false;
  }

  private static boolean extra(JsonNode node, String... keys) {
    Set<String> allowed = Set.of(keys);
    Iterator<String> names = node.fieldNames();
    while (names.hasNext()) {
      if (!allowed.contains(names.next())) {
        return true;
      }
    }
    return false;
  }

  private static VerifiedDisclosure disclosureOf(
      JsonNode record, JsonNode opening, JsonNode policy, JsonNode pins, JsonNode heldReceiptHashes) throws Refusal {
    if (record == null || !record.isObject() || missing(record, "hybrid", "receipt", "pqCoseHex")) {
      throw new Refusal("dispute-shape");
    }
    // The shape is read first, as the reference reads it; `claims` may be an
    // object or an array at this stage. Only then is an extra wrapper member
    // refused, before the hybrid check.
    if (!Erasure.isOne(record.get("hybrid")) || !record.get("pqCoseHex").isTextual()) {
      throw new Refusal("dispute-shape");
    }
    JsonNode receipt = record.get("receipt");
    if (receipt == null
        || !receipt.isObject()
        || receipt.get("claims") == null
        || !(receipt.get("claims").isObject() || receipt.get("claims").isArray())) {
      throw new Refusal("dispute-shape");
    }
    for (String name : List.of("coseHex", "publicKeyPem", "signature")) {
      JsonNode field = receipt.get(name);
      if (field == null || !field.isTextual()) {
        throw new Refusal("dispute-shape");
      }
    }
    if (!"cose".equals(receipt.path("encoding").textValue())) {
      throw new Refusal("dispute-shape");
    }
    if (extra(record, "hybrid", "receipt", "pqCoseHex")) {
      throw new Refusal("pq-suite-mismatch");
    }
    List<byte[][]> pairs = Erasure.policy(policy);
    if (pairs == null) {
      throw new Refusal("hybrid-policy-invalid");
    }
    String pqHex = record.get("pqCoseHex").textValue();
    if (pqHex.isEmpty()) {
      throw new Refusal("pq-signature-missing");
    }
    if (pqHex.length() > Erasure.HEX_MAX) {
      throw new Refusal("pq-signature-bad");
    }
    String classicHex = receipt.get("coseHex").textValue();
    if (classicHex.length() > Erasure.HEX_MAX) {
      throw new Refusal("pq-suite-mismatch");
    }
    Cose.Sign1 opened = Erasure.readClassic(receipt.get("coseHex"), null, "pq-suite-mismatch", false);
    byte[] classicBytes = Cose.hexBytes(receipt.get("coseHex"));
    Cose.Sign1 suite = Erasure.pqSuite(classicBytes, opened, pqHex, CTY_DISCLOSURE);
    DisclosureClaims signed;
    try {
      signed = disclosurePayload(opened.payload(), true);
    } catch (Refusal refusal) {
      throw new Refusal("pq-suite-mismatch");
    }
    DisclosureClaims presented = null;
    try {
      presented = normalizeDisclosure(receipt.get("claims"), true, true);
    } catch (Refusal refusal) {
      presented = null;
    }
    if (!signed.equals(presented)) {
      throw new Refusal("pq-suite-mismatch");
    }
    byte[][] chosen = Erasure.pqChosen(opened, suite, pairs);
    if (!Erasure.classicDerOk(opened, chosen[0], CTY_DISCLOSURE)) {
      throw new Refusal("classic-signature-bad");
    }
    Erasure.pqSignature(suite, chosen[1]);
    if (signed.id.isEmpty()) {
      throw new Refusal("missing-dispute-id");
    }
    VerifiedOpening verified;
    try {
      verified = openingOf(opening, pins, heldReceiptHashes);
    } catch (Refusal refusal) {
      throw new Refusal("opening-unverified");
    }
    if (!sameHash(signed.openingHash, verified.digest)) {
      throw new Refusal("opening-unverified");
    }
    if (!signed.id.equals(verified.claims.id)) {
      throw new Refusal("dispute-id-mismatch");
    }
    if (!allowed(verified.claims, roots(pins).arbiter).contains(signed.recipient)) {
      throw new Refusal("recipient-not-party");
    }
    Set<String> held = new HashSet<>(heldList(heldReceiptHashes));
    Set<String> openedHashes = new HashSet<>(verified.claims.hashes);
    for (Row row : signed.rows) {
      if (!openedHashes.contains(row.hash) || !held.contains(row.hash)) {
        throw new Refusal("receipt-unheld");
      }
      List<String> asked = List.of();
      for (Row openedRow : verified.claims.rows) {
        if (openedRow.hash.equals(row.hash)) {
          asked = openedRow.names;
          break;
        }
      }
      for (String name : row.names) {
        String code = claimRefusal(name, asked, verified.claims.checks);
        if (code != null) {
          throw new Refusal(code);
        }
      }
    }
    return new VerifiedDisclosure(signed, verified.claims, classicBytes, Cose.objectHash(classicBytes), chosen);
  }

  private static RetentionClaims retentionOf(JsonNode statement, VerifiedDisclosure bound) throws Refusal {
    if (statement == null || !statement.isObject()) {
      throw new Refusal("dispute-shape");
    }
    JsonNode coseHex = statement.get("coseHex");
    JsonNode pem = statement.get("publicKeyPem");
    JsonNode claims = statement.get("claims");
    if (coseHex == null || !coseHex.isTextual() || pem == null || !pem.isTextual() || claims == null || !claims.isObject()) {
      throw new Refusal("dispute-shape");
    }
    JsonNode classicHex = TextNode.valueOf(HexFormat.of().formatHex(bound.cose));
    Cose.Sign1 reopened = Erasure.readClassic(classicHex, CTY_DISCLOSURE, "dispute-shape", false);
    DisclosureClaims derived;
    try {
      derived = disclosurePayload(reopened.payload(), false);
    } catch (Refusal refusal) {
      throw new Refusal("dispute-shape");
    }
    String digest = Cose.objectHash(bound.cose);
    if (!sameHash(digest, bound.digest)) {
      throw new Refusal("retention-record-hash");
    }
    if (!derived.equals(bound.claims)) {
      throw new Refusal("dispute-shape");
    }
    Cose.Sign1 ret = Erasure.readClassic(coseHex, CTY_RETENTION, "dispute-shape", true);
    RetentionClaims decoded = retentionPayload(ret.payload());
    RetentionClaims presented = null;
    try {
      presented = normalizeRetention(claims, true);
    } catch (Refusal refusal) {
      presented = null;
    }
    if (!decoded.equals(presented)) {
      throw new Refusal("dispute-shape");
    }
    if (!decoded.id.equals(derived.id)) {
      throw new Refusal("retention-dispute-mismatch");
    }
    if (!decoded.thumb.equals(derived.recipient)) {
      throw new Refusal("retention-thumbprint-mismatch");
    }
    if (!Erasure.classicOk(ret, pem.textValue(), CTY_RETENTION)) {
      throw new Refusal("retention-signature");
    }
    if (!decoded.thumb.equals(thumb(pem.textValue()))) {
      throw new Refusal("retention-thumbprint-mismatch");
    }
    if (!sameHash(decoded.digest, digest)) {
      throw new Refusal("retention-record-hash");
    }
    if (decoded.until > derived.until) {
      throw new Refusal("retention-until-exceeded");
    }
    Set<String> disclosed = new HashSet<>();
    for (Row row : derived.rows) {
      disclosed.addAll(row.names);
    }
    for (String name : decoded.names) {
      if (!disclosed.contains(name)) {
        throw new Refusal("retention-claim-undisclosed");
      }
    }
    return decoded;
  }

  private static Stated retentionStated(JsonNode statement, VerifiedDisclosure bound) {
    try {
      return new Stated(true, null, retentionOf(statement, bound));
    } catch (Refusal refusal) {
      String code = refusal.getMessage();
      RetentionClaims claims = BOUND.contains(code) ? boundClaims(statement) : null;
      return new Stated(false, code, claims);
    }
  }

  private static RetentionClaims boundClaims(JsonNode statement) {
    try {
      if (statement == null) {
        return null;
      }
      Cose.Sign1 ret = Erasure.readClassic(statement.get("coseHex"), CTY_RETENTION, "dispute-shape", true);
      return retentionPayload(ret.payload());
    } catch (Refusal refusal) {
      return null;
    }
  }
}
