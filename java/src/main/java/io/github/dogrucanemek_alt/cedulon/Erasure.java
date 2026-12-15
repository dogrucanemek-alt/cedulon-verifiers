package io.github.dogrucanemek_alt.cedulon;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.TextNode;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * An erasure record: which claims of which receipts an issuer destroyed, and when.
 *
 * <p>The record is a hybrid COSE_Sign1 in the receipt slot. Its content type is {@code
 * application/cedulon-erasure-record}. The carried public key and the outer signature text are not
 * the trust decision: the classic half must verify under a pinned issuer root, {@code signer} must
 * be that root's SPKI thumbprint, and the ML-DSA-87 half must match a configured pair.
 *
 * <p>Check order: shape, classic COSE, signed and presented claims, classic pin, SPKI thumbprint,
 * then the hybrid pair and the PQ half. A refusal is a code.
 */
public final class Erasure {
  private Erasure() {}

  /** The verdict of one erasure record. {@code code} is null when the record is accepted. */
  public record Result(boolean ok, String code) {}

  private static final String CTY = "application/cedulon-erasure-record";
  private static final String PAIR = "cedulon-pair";
  static final int HEX_MAX = 131072;
  private static final int MAX_ROWS = 256;
  private static final int MAX_NAMES = 32;
  private static final int PQ_SIG_LEN = 4627;
  private static final long L_HASHES = -70901L;
  private static final long L_CLAIMS = -70902L;
  private static final long L_AT = -70903L;
  private static final long L_BASIS = -70904L;
  private static final long L_SIGNER = -70905L;
  private static final Pattern HASH = Pattern.compile("[0-9a-f]{64}");
  private static final Set<String> ERASABLE = Set.of("amount", "currency", "payee", "payer", "x402PaymentRef");
  private static final Set<String> BASES = Set.of("retention-ended", "subject-request");

  private record Row(String hash, List<String> names) {}

  private record Claims(List<String> hashes, List<Row> rows, long at, String basis, String signer) {}

  private static final class Snap {
    final JsonNode receipt;
    final String pq;

    Snap(JsonNode receipt, String pq) {
      this.receipt = receipt;
      this.pq = pq;
    }
  }

  /**
   * Verifies an erasure record. {@code issuerPins} is one PEM string or a list of them. {@code
   * hybridPolicy} is the policy object ({@code mode}, {@code issuerId}, {@code receiptPairs},
   * {@code checkpointPairs}), parsed with {@link Verifier#jsonMapper()}.
   *
   * @param record the erasure record
   * @param issuerPins the pinned issuer roots
   * @param hybridPolicy the hybrid policy
   * @return the verdict
   */
  public static Result verify(JsonNode record, JsonNode issuerPins, JsonNode hybridPolicy) {
    Snap snap = snapshot(record);
    if (snap == null) {
      return no("erasure-shape");
    }
    List<String> pins = copyPins(issuerPins);
    if (pins == null) {
      return no("erasure-shape");
    }
    Cose.Sign1 opened;
    try {
      opened = readClassic(snap.receipt.get("coseHex"));
    } catch (Refusal r) {
      return no(shapeCode(r));
    }
    Claims decoded;
    try {
      decoded = fromPayload(opened.payload());
    } catch (Refusal r) {
      return no(shapeCode(r));
    }
    Claims presented = normalize(snap.receipt.get("claims"), true);
    if (presented == null || !same(presented, decoded)) {
      return no("erasure-shape");
    }
    String signer = null;
    for (String pem : pins) {
      if (classicOk(opened, pem)) {
        signer = pem;
        break;
      }
    }
    if (signer == null) {
      return no("unpinned-signer");
    }
    Object[] key = Cose.ed25519Key(signer);
    if (key == null) {
      return no("erasure-shape");
    }
    String thumb = HexFormat.of().formatHex(Cose.digest("SHA-256", (byte[]) key[1]));
    if (!thumb.equals(decoded.signer())) {
      return no("signer-mismatch");
    }
    List<byte[][]> pairs = policy(hybridPolicy);
    if (pairs == null) {
      return no("hybrid-policy-invalid");
    }
    byte[] classicBytes;
    try {
      classicBytes = Cose.hexBytes(snap.receipt.get("coseHex"));
    } catch (Refusal r) {
      return no("erasure-shape");
    }
    String code = pq(classicBytes, opened, snap.pq, pairs);
    return code == null ? new Result(true, null) : no(code);
  }

  private static Result no(String code) {
    return new Result(false, code);
  }

  private static String shapeCode(Refusal refusal) {
    return "cbor-too-large".equals(refusal.getMessage()) ? "cbor-too-large" : "erasure-shape";
  }

  private static Snap snapshot(JsonNode record) {
    if (record == null || !record.isObject()) {
      return null;
    }
    Iterator<String> names = record.fieldNames();
    while (names.hasNext()) {
      String name = names.next();
      if (!name.equals("hybrid") && !name.equals("receipt") && !name.equals("pqCoseHex")) {
        return null;
      }
    }
    if (!record.has("hybrid") || !record.has("receipt") || !isOne(record.get("hybrid"))) {
      return null;
    }
    if (record.has("pqCoseHex") && !record.get("pqCoseHex").isTextual()) {
      return null;
    }
    String pq = record.has("pqCoseHex") ? record.get("pqCoseHex").textValue() : "";
    JsonNode receipt = record.get("receipt");
    if (!exact(receipt, "claims", "coseHex", "publicKeyPem", "encoding", "signature")) {
      return null;
    }
    if (!receipt.get("claims").isObject()) {
      return null;
    }
    for (String name : new String[] {"coseHex", "publicKeyPem", "signature"}) {
      if (!receipt.get(name).isTextual()) {
        return null;
      }
    }
    if (!"cose".equals(text(receipt.get("encoding")))) {
      return null;
    }
    return new Snap(receipt, pq);
  }

  static boolean isOne(JsonNode value) {
    return value != null && value.isNumber() && PublicValue.sameNumber(value, 1L);
  }

  private static boolean exact(JsonNode node, String... keys) {
    if (node == null || !node.isObject() || node.size() != keys.length) {
      return false;
    }
    for (String key : keys) {
      if (!node.has(key)) {
        return false;
      }
    }
    return true;
  }

  private static String text(JsonNode node) {
    return node != null && node.isTextual() ? node.textValue() : null;
  }

  private static List<String> copyPins(JsonNode value) {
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

  static Long asUint(JsonNode value) {
    if (value == null || !value.isNumber()) {
      return null;
    }
    if (value.isIntegralNumber()) {
      BigInteger n = value.bigIntegerValue();
      if (n.signum() < 0 || n.compareTo(BigInteger.valueOf(Cbor.MAX_SAFE)) > 0) {
        return null;
      }
      return n.longValue();
    }
    double f = value.doubleValue();
    if (!Double.isFinite(f) || f != Math.rint(f) || f < 0 || f > Cbor.MAX_SAFE) {
      return null;
    }
    return (long) f;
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

  private static List<String> textList(Object value) {
    if (!(value instanceof List<?> list)) {
      return null;
    }
    List<String> out = new ArrayList<>();
    for (Object item : list) {
      if (!(item instanceof String s)) {
        return null;
      }
      out.add(s);
    }
    return out;
  }

  private static List<String> sorted(List<String> in) {
    List<String> out = new ArrayList<>(in);
    Collections.sort(out);
    return out;
  }

  private static boolean dup(List<String> sorted) {
    for (int i = 1; i < sorted.size(); i++) {
      if (sorted.get(i).equals(sorted.get(i - 1))) {
        return true;
      }
    }
    return false;
  }

  private static List<String> bound(List<String> raw, boolean ordered) {
    if (raw == null) {
      return null;
    }
    List<String> sorted = sorted(raw);
    if (dup(sorted) || (ordered && !raw.equals(sorted))) {
      return null;
    }
    return ordered ? raw : sorted;
  }

  private static List<String> hashList(List<String> raw, boolean ordered) {
    if (raw == null || raw.size() < 1 || raw.size() > MAX_ROWS) {
      return null;
    }
    for (String item : raw) {
      if (!HASH.matcher(item).matches()) {
        return null;
      }
    }
    return bound(raw, ordered);
  }

  private static List<String> nameList(List<String> raw, boolean ordered) {
    if (raw == null || raw.size() < 1 || raw.size() > MAX_NAMES) {
      return null;
    }
    for (String item : raw) {
      if (!ERASABLE.contains(item)) {
        return null;
      }
    }
    return bound(raw, ordered);
  }

  private static List<Row> finishRows(List<Row> out, List<String> hashes, boolean ordered) {
    List<Row> sorted = new ArrayList<>(out);
    sorted.sort(Comparator.comparing(Row::hash));
    for (int i = 1; i < sorted.size(); i++) {
      if (sorted.get(i).hash().equals(sorted.get(i - 1).hash())) {
        return null;
      }
    }
    if (ordered && !out.equals(sorted)) {
      return null;
    }
    Set<String> seen = new HashSet<>();
    for (Row row : sorted) {
      seen.add(row.hash());
    }
    for (String digest : hashes) {
      if (!seen.contains(digest)) {
        return null;
      }
    }
    return ordered ? out : sorted;
  }

  private static List<Row> rowsJson(JsonNode value, List<String> hashes, boolean ordered) {
    if (value == null || !value.isArray() || value.size() != hashes.size()) {
      return null;
    }
    List<Row> out = new ArrayList<>();
    for (JsonNode item : value) {
      if (!exact(item, "receiptHash", "claims")) {
        return null;
      }
      String digest = text(item.get("receiptHash"));
      if (digest == null || !HASH.matcher(digest).matches()) {
        return null;
      }
      List<String> names = nameList(strings(item.get("claims"), 1, MAX_NAMES), ordered);
      if (names == null) {
        return null;
      }
      out.add(new Row(digest, names));
    }
    return finishRows(out, hashes, ordered);
  }

  private static List<Row> rowsCbor(Object value, List<String> hashes, boolean ordered) {
    if (!(value instanceof List<?> list) || list.size() != hashes.size()) {
      return null;
    }
    List<Row> out = new ArrayList<>();
    for (Object item : list) {
      if (!(item instanceof List<?> pair) || pair.size() != 2 || !(pair.get(0) instanceof String digest)) {
        return null;
      }
      if (!HASH.matcher(digest).matches()) {
        return null;
      }
      List<String> names = nameList(textList(pair.get(1)), ordered);
      if (names == null) {
        return null;
      }
      out.add(new Row(digest, names));
    }
    return finishRows(out, hashes, ordered);
  }

  private static Claims normalize(JsonNode value, boolean ordered) {
    if (!exact(value, "receiptHashes", "claims", "erasedAtMs", "basis", "signer")) {
      return null;
    }
    List<String> hashes = hashList(strings(value.get("receiptHashes"), 1, MAX_ROWS), ordered);
    if (hashes == null) {
      return null;
    }
    List<Row> rows = rowsJson(value.get("claims"), hashes, ordered);
    if (rows == null) {
      return null;
    }
    Long at = asUint(value.get("erasedAtMs"));
    String basis = text(value.get("basis"));
    String signer = text(value.get("signer"));
    if (at == null || basis == null || !BASES.contains(basis) || signer == null || !HASH.matcher(signer).matches()) {
      return null;
    }
    return new Claims(hashes, rows, at, basis, signer);
  }

  private static boolean same(Claims left, Claims right) {
    return left.at() == right.at()
        && left.basis().equals(right.basis())
        && left.signer().equals(right.signer())
        && left.hashes().equals(right.hashes())
        && left.rows().equals(right.rows());
  }

  private static boolean exactLabels(Cbor.CborMap map) {
    if (map.pairs().size() != 5) {
      return false;
    }
    long[] labels = {L_HASHES, L_CLAIMS, L_AT, L_BASIS, L_SIGNER};
    boolean[] seen = new boolean[labels.length];
    for (Cbor.Pair pair : map.pairs()) {
      if (!(pair.key() instanceof Long key)) {
        return false;
      }
      int at = -1;
      for (int i = 0; i < labels.length; i++) {
        if (labels[i] == key) {
          at = i;
        }
      }
      if (at < 0 || seen[at]) {
        return false;
      }
      seen[at] = true;
    }
    return true;
  }

  private static Claims fromPayload(byte[] payload) throws Refusal {
    Object decoded;
    try {
      decoded = Cbor.decode(payload);
    } catch (Refusal refusal) {
      throw new Refusal(shapeCode(refusal));
    }
    if (!(decoded instanceof Cbor.CborMap map) || !exactLabels(map)) {
      throw new Refusal("erasure-shape");
    }
    List<String> hashes = hashList(textList(map.get(L_HASHES)), true);
    if (hashes == null || !(map.get(L_AT) instanceof Long at)) {
      throw new Refusal("erasure-shape");
    }
    if (!(map.get(L_BASIS) instanceof String basis) || !(map.get(L_SIGNER) instanceof String signer)) {
      throw new Refusal("erasure-shape");
    }
    if (at < 0 || at > Cbor.MAX_SAFE) {
      throw new Refusal("erasure-shape");
    }
    List<Row> rows = rowsCbor(map.get(L_CLAIMS), hashes, true);
    if (rows == null || !BASES.contains(basis) || !HASH.matcher(signer).matches()) {
      throw new Refusal("erasure-shape");
    }
    return new Claims(hashes, rows, at, basis, signer);
  }

  private static Cose.Sign1 open(byte[] octets) throws Refusal {
    Cose.Sign1 msg = Cose.parseSign1(octets);
    Cbor.CborMap header = msg.header();
    if (!(header.get(1L) instanceof Long)
        || !(header.get(3L) instanceof String)
        || !(header.get(4L) instanceof Cbor.Bytes)
        || !Cose.critOk(header)) {
      throw new Refusal("cose-protected-header");
    }
    return msg;
  }

  private static Cose.Sign1 readClassic(JsonNode coseHex) throws Refusal {
    return readClassic(coseHex, CTY, "erasure-shape", false);
  }

  /**
   * Opens a classic COSE_Sign1. {@code contentType} null skips the content-type comparison. When
   * {@code named} is false, a decoder refusal other than {@code cbor-too-large} becomes {@code
   * shape}. The length is {@link String#length()}, UTF-16 code units.
   */
  static Cose.Sign1 readClassic(JsonNode coseHex, String contentType, String shape, boolean named) throws Refusal {
    if (coseHex == null || !coseHex.isTextual()) {
      throw new Refusal(shape);
    }
    if (coseHex.textValue().length() > HEX_MAX) {
      throw new Refusal("cbor-too-large");
    }
    Cose.Sign1 msg;
    try {
      msg = open(Cose.hexBytes(coseHex));
    } catch (Refusal refusal) {
      throw new Refusal(named || "cbor-too-large".equals(refusal.getMessage()) ? refusal.getMessage() : shape);
    }
    if (contentType != null && !contentType.equals(msg.header().get(3L))) {
      throw new Refusal(shape);
    }
    return msg;
  }

  static boolean classicOk(Cose.Sign1 msg, String pem, String contentType) {
    return Long.valueOf(-19L).equals(msg.header().get(1L)) && Cose.verifySign1(msg, pem, contentType);
  }

  private static boolean classicOk(Cose.Sign1 msg, String pem) {
    return classicOk(msg, pem, CTY);
  }

  static boolean classicDerOk(Cose.Sign1 msg, byte[] der, String contentType) {
    String body = Base64.getEncoder().encodeToString(der);
    String pem = "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n";
    return classicOk(msg, pem, contentType);
  }

  private static boolean issuerOk(JsonNode value) {
    // UTF-16 code units, the same length and per-unit check as the reference.
    String s = text(value);
    if (s == null) {
      return false;
    }
    int n = s.length();
    if (n < 1 || n > 256) {
      return false;
    }
    for (int i = 0; i < n; i++) {
      char c = s.charAt(i);
      if (c < 0x20 || c == 0x7f) {
        return false;
      }
    }
    return true;
  }

  private static boolean remember(Map<String, String> seen, byte[] der) {
    String kid = HexFormat.of().formatHex(Cose.kidOf(der));
    String body = HexFormat.of().formatHex(der);
    String prev = seen.putIfAbsent(kid, body);
    return prev == null || prev.equals(body);
  }

  private static List<byte[][]> role(JsonNode value, Map<String, String> edKids, Map<String, String> pqKids) {
    if (value == null || !value.isArray() || value.size() < 1 || value.size() > 32) {
      return null;
    }
    List<byte[][]> out = new ArrayList<>();
    for (JsonNode entry : value) {
      if (!exact(entry, "ed25519Spki", "mlDsa87Spki")) {
        return null;
      }
      String edText = text(entry.get("ed25519Spki"));
      String pqText = text(entry.get("mlDsa87Spki"));
      if (edText == null || pqText == null) {
        return null;
      }
      byte[] ed = PublicValue.spkiDer(edText);
      byte[] pq = PublicValue.spkiDer(pqText);
      if (!PublicValue.canonicalSpki(ed, false) || !PublicValue.canonicalSpki(pq, true)) {
        return null;
      }
      if (!remember(edKids, ed) || !remember(pqKids, pq)) {
        return null;
      }
      out.add(new byte[][] {ed, pq});
    }
    return out;
  }

  static List<byte[][]> policy(JsonNode policy) {
    if (!exact(policy, "mode", "issuerId", "receiptPairs", "checkpointPairs")) {
      return null;
    }
    if (!"hybrid".equals(text(policy.get("mode"))) || !issuerOk(policy.get("issuerId"))) {
      return null;
    }
    Map<String, String> edKids = new HashMap<>();
    Map<String, String> pqKids = new HashMap<>();
    List<byte[][]> receipt = role(policy.get("receiptPairs"), edKids, pqKids);
    if (receipt == null || role(policy.get("checkpointPairs"), edKids, pqKids) == null) {
      return null;
    }
    return receipt;
  }

  private static boolean labelsOk(Cbor.CborMap header, boolean pq) {
    boolean saw = false;
    for (Cbor.Pair pair : header.pairs()) {
      if (pair.key() instanceof Long n && (n == 1L || n == 2L || n == 3L || n == 4L)) {
        continue;
      }
      if (pair.key() instanceof String s && s.equals(PAIR)) {
        if (!pq) {
          return false;
        }
        saw = true;
        continue;
      }
      return false;
    }
    return !pq || saw;
  }

  private static String pq(byte[] classicBytes, Cose.Sign1 classic, String pqHex, List<byte[][]> pairs) {
    try {
      Cose.Sign1 opened = pqSuite(classicBytes, classic, pqHex, CTY);
      byte[][] chosen = pqChosen(classic, opened, pairs);
      pqSignature(opened, chosen[1]);
      return null;
    } catch (Refusal refusal) {
      return refusal.getMessage();
    }
  }

  static Cose.Sign1 pqSuite(byte[] classicBytes, Cose.Sign1 classic, String pqHex, String contentType) throws Refusal {
    if (pqHex.isEmpty()) {
      throw new Refusal("pq-signature-missing");
    }
    if (pqHex.length() > HEX_MAX) {
      throw new Refusal("pq-signature-bad");
    }
    Cose.Sign1 opened;
    try {
      opened = open(Cose.hexBytes(TextNode.valueOf(pqHex)));
    } catch (Refusal refusal) {
      throw new Refusal("pq-signature-bad");
    }
    if (!labelsOk(classic.header(), false) || !labelsOk(opened.header(), true)) {
      throw new Refusal("pq-suite-mismatch");
    }
    if (!Long.valueOf(-19L).equals(classic.header().get(1L)) || !Long.valueOf(-50L).equals(opened.header().get(1L))) {
      throw new Refusal("pq-suite-mismatch");
    }
    if (!contentType.equals(classic.header().get(3L))
        || !contentType.equals(opened.header().get(3L))
        || !Arrays.equals(opened.payload(), classic.payload())) {
      throw new Refusal("pq-suite-mismatch");
    }
    byte[] digest = Cose.digest("SHA-384", classicBytes);
    byte[] want = Cbor.encode(List.of(1L, List.of(-19L, -50L), new Cbor.Bytes(digest)));
    byte[] got = Cbor.encode(opened.header().get(PAIR));
    if (want == null || got == null || !Arrays.equals(got, want)) {
      throw new Refusal("pq-suite-mismatch");
    }
    return opened;
  }

  static byte[][] pqChosen(Cose.Sign1 classic, Cose.Sign1 opened, List<byte[][]> pairs) throws Refusal {
    if (!(classic.header().get(4L) instanceof Cbor.Bytes ck) || !(opened.header().get(4L) instanceof Cbor.Bytes qk)) {
      throw new Refusal("issuer-key-mismatch");
    }
    byte[][] chosen = null;
    for (byte[][] pair : pairs) {
      if (Arrays.equals(Cose.kidOf(pair[0]), ck.value()) && Arrays.equals(Cose.kidOf(pair[1]), qk.value())) {
        chosen = pair;
        break;
      }
    }
    if (chosen == null) {
      throw new Refusal("issuer-key-mismatch");
    }
    if (opened.signature().length != PQ_SIG_LEN) {
      throw new Refusal("pq-signature-bad");
    }
    return chosen;
  }

  static void pqSignature(Cose.Sign1 opened, byte[] pqDer) throws Refusal {
    try {
      MLDSAPublicKeyParameters pub = new MLDSAPublicKeyParameters(
          MLDSAParameters.ml_dsa_87, Arrays.copyOfRange(pqDer, PublicValue.MLDSA87_PREFIX.length, pqDer.length));
      MLDSASigner signer = new MLDSASigner();
      signer.init(false, pub);
      byte[] tbs = Cose.sigStructure(opened.protectedBytes(), opened.payload());
      signer.update(tbs, 0, tbs.length);
      if (!signer.verifySignature(opened.signature())) {
        throw new Refusal("pq-signature-bad");
      }
    } catch (Refusal refusal) {
      throw refusal;
    } catch (RuntimeException e) {
      throw new Refusal("pq-signature-bad");
    }
  }
}
