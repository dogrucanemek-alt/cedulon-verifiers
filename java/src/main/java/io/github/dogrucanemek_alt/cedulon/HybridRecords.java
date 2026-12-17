package io.github.dogrucanemek_alt.cedulon;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * Hybrid records from the published 0.24.0. Trust is the caller's pins. A refusal keeps the
 * reference code and detail, including an empty detail. A dispute chain returns a report.
 */
public final class HybridRecords {
  private HybridRecords() {}

  private static final String BLINDED = "application/cedulon-receipt+sd-cwt";
  private static final String KBT = "application/kb+cwt";
  private static final String MANIFEST = "application/cedulon-manifest+cbor";
  private static final String INCLUSION = "application/cedulon-inclusion+cbor";
  private static final String DECISION = "application/cedulon-decision-record+cbor";
  private static final String COUNTER = "application/cedulon-countersign+cbor";
  private static final String RAIL = "application/cedulon-rail-extract+json";
  private static final String EFFECT = "application/cedulon-effect-extract+json";
  private static final String OPENING = "application/cedulon-dispute-opening";
  private static final String DISCLOSURE = "application/cedulon-disclosure-record";
  private static final String RETENTION = "application/cedulon-recipient-retention";
  private static final String PAIR = "cedulon-pair";
  private static final String RFC9162 = "rfc9162-sha256";
  private static final long SD_CWT = 293L;
  private static final long KBT_TYP = 294L;
  private static final long SD_ALG = -16L;
  private static final int HEX_MAX = 131072;
  private static final int PQ_SIG = 4627;
  private static final BigInteger MAX_SAFE = BigInteger.valueOf(Cbor.MAX_SAFE);
  private static final Pattern AMOUNT = Pattern.compile("^(0|[1-9][0-9]*)$");
  private static final Pattern HASH = Pattern.compile("^[0-9a-f]{64}$");
  private static final Set<String> BOUND = Set.of("retention-until-exceeded", "retention-claim-undisclosed");
  private static final Set<String> TRUST = Set.of("policy", "receiptPairs", "checkpointPairs", "ed25519Spki", "mlDsa87Spki");
  private static final Set<String> MANIFEST_MEMBERS = Set.of("body", "signature", "publicKeyPem", "encoding", "coseHex");
  private static final Set<String> DECISION_MEMBERS = Set.of("claims", "publicKeyPem", "encoding", "coseHex");
  private static final String[] DECISION_NAMES = {
    "decider", "subject", "requestHash", "policyHash", "inputsHash", "decision", "reasonCode",
    "ref", "effectHash", "timestampMs", "nonce", "prevRecordHash", "effectClass"
  };
  private static final String[] INCLUSION_MEMBERS = {
    "statementHash", "index", "treeHead", "issuerPublicKeyPem", "coseHex", "alg", "treeSize", "witnessPqCoseHex"
  };
  private static final String[] COUNTER_MEMBERS = {"encoding", "coseHex", "counterCoseHex", "counterPqCoseHex"};
  private static final String[] CLASSIC_KEYS = {"claims", "coseHex", "encoding", "signature", "publicKeyPem"};

  /** One case. A dispute chain sets {@code hasReport} and leaves {@code result} unused. */
  public record Outcome(Hybrid.Result result, Dispute.Report report, boolean hasReport) {}

  private record FullPin(byte[] ed, byte[] pq, String edPem) {}

  private record Pins(Hybrid.Result error, List<FullPin> pins, List<List<FullPin>> groups, List<String> arbiter) {}

  private record Envelope(Hybrid.Result result, FullPin pin) {}

  private record Opened(JsonNode nested, Cose.Sign1 classic, Cose.Sign1 pq, byte[] classicBytes) {}

  private record Halves(Opened opened, Hybrid.Result error) {}

  private record Found(FullPin pin, Hybrid.Result error) {}

  private record Hex(byte[] bytes, String detail) {}

  private record Presented(Cbor.CborMap payload, String code) {}

  private record Stated(boolean ok, String code, Dispute.RetentionClaims body) {}

  private record TextField(boolean ok, String text) {}

  private static final class Jcs extends RuntimeException {
    Jcs(String name) {
      super(name);
    }
  }

  /**
   * Checks one hybrid-records case. {@code kind} is the directory name. {@code pins} maps a pin
   * name to its pair.
   */
  public static Outcome verify(String kind, JsonNode evidence, JsonNode caller, Map<String, Hybrid.Pair> named) {
    JsonNode call = caller == null ? JsonNodeFactory.instance.objectNode() : caller;
    return switch (kind) {
      case "dispute-opening" -> {
        Pins roots = resolveRoots(call.get("roots"), named);
        if (roots.error != null) {
          yield single(roots.error);
        }
        List<String> held = strings(call.get("heldReceiptHashes"));
        if (held == null) {
          yield single(blank("dispute-shape"));
        }
        if (!obj(evidence == null ? null : evidence.get("opening"))) {
          yield single(fail("pq-suite-mismatch", "wrapper-type"));
        }
        yield single(verifyOpening(evidence.get("opening"), roots.groups, held));
      }
      case "recipient-retention" -> {
        Pins pol = resolveFull(call.get("recipientPolicy"), named);
        if (pol.error != null) {
          yield single(pol.error);
        }
        if (evidence == null || !obj(evidence.get("statement")) || !obj(evidence.get("disclosure"))) {
          yield single(blank("dispute-shape"));
        }
        yield single(verifyRetention(evidence.get("statement"), evidence.get("disclosure"), pol.pins));
      }
      case "rail-extract" -> single(verifyExtract(evidence == null ? null : evidence.get("extract"), call.get("policy"), named, RAIL, true));
      case "effect-extract" -> single(verifyExtract(evidence == null ? null : evidence.get("extract"), call.get("policy"), named, EFFECT, false));
      case "manifest" -> single(verifyWrapped(evidence == null ? null : evidence.get("manifest"), call.get("policy"), named, MANIFEST, MANIFEST_MEMBERS, HybridRecords::manifestClaims));
      case "decision-record" -> single(verifyWrapped(evidence == null ? null : evidence.get("record"), call.get("policy"), named, DECISION, DECISION_MEMBERS, HybridRecords::decisionClaims));
      case "inclusion" -> single(verifySibling(evidence == null ? null : evidence.get("receipt"), call.get("policy"), named, true, INCLUSION));
      case "countersign" -> single(verifySibling(evidence == null ? null : evidence.get("receipt"), call.get("policy"), named, false, COUNTER));
      case "blinded-holder" -> {
        Pins pol = resolveFull(call.get("policy"), named);
        if (pol.error != null) {
          yield single(pol.error);
        }
        if (evidence == null || !obj(evidence.get("presentation"))) {
          yield single(fail("pq-suite-mismatch", "presented-object"));
        }
        String aud = text(call.get("aud"));
        yield single(verifyHolder(evidence.get("presentation"), pol.pins, aud == null ? "" : aud));
      }
      case "dispute" -> new Outcome(null, verifyDispute(evidence, call, named), true);
      default -> single(blank("dispute-shape"));
    };
  }

  private static Outcome single(Hybrid.Result result) {
    return new Outcome(result, null, false);
  }

  private static Hybrid.Result ok() {
    return new Hybrid.Result(true, "", "");
  }

  private static Hybrid.Result fail(String code, String detail) {
    return new Hybrid.Result(false, code, detail);
  }

  private static Hybrid.Result blank(String code) {
    return fail(code, "");
  }

  private static Pins resolveFull(JsonNode spec, Map<String, Hybrid.Pair> named) {
    if (!obj(spec)) {
      return bad("hybrid-policy-invalid", "policy");
    }
    JsonNode raw = spec.get("pins");
    if (raw == null || !raw.isArray() || raw.isEmpty() || raw.size() > 32) {
      return bad("hybrid-policy-invalid", "policy");
    }
    List<FullPin> out = new ArrayList<>();
    Map<String, String> edKids = new HashMap<>();
    Map<String, String> pqKids = new HashMap<>();
    for (JsonNode item : raw) {
      if (named == null || !item.isTextual()) {
        return bad("hybrid-policy-invalid", "policy");
      }
      Hybrid.Pair pair = named.get(item.textValue());
      if (pair == null || pair.ed25519Spki() == null || pair.mlDsa87Spki() == null) {
        return bad("hybrid-policy-invalid", "policy");
      }
      byte[] ed = PublicValue.spkiDer(pair.ed25519Spki());
      byte[] pq = PublicValue.spkiDer(pair.mlDsa87Spki());
      if (ed == null || pq == null || !PublicValue.canonicalSpki(ed, false) || !PublicValue.canonicalSpki(pq, true)) {
        return bad("hybrid-policy-invalid", "policy");
      }
      if (collides(edKids, ed) || collides(pqKids, pq)) {
        return bad("hybrid-policy-invalid", "policy");
      }
      out.add(new FullPin(ed, pq, pair.ed25519Spki()));
    }
    return new Pins(null, out, null, null);
  }

  private static Pins resolveRoots(JsonNode spec, Map<String, Hybrid.Pair> named) {
    if (!obj(spec)) {
      return bad("hybrid-policy-invalid", "roots");
    }
    Iterator<String> names = spec.fieldNames();
    while (names.hasNext()) {
      String key = names.next();
      if (!key.equals("issuer") && !key.equals("payee") && !key.equals("arbiter")) {
        return bad("hybrid-policy-invalid", "roots");
      }
    }
    if (!spec.has("issuer")) {
      return bad("hybrid-policy-invalid", "roots.issuer");
    }
    List<List<FullPin>> groups = new ArrayList<>();
    List<String> arbiter = new ArrayList<>();
    for (String name : new String[] {"issuer", "payee", "arbiter"}) {
      if (!spec.has(name) || spec.get(name) == null || spec.get(name).isNull()) {
        continue;
      }
      Pins pins = resolveFull(spec.get(name), named);
      if (pins.error != null) {
        return bad("hybrid-policy-invalid", "roots." + name);
      }
      groups.add(pins.pins);
      if (name.equals("arbiter")) {
        for (FullPin pin : pins.pins) {
          arbiter.add(pin.edPem);
        }
      }
    }
    return new Pins(null, null, groups, arbiter);
  }

  private static Pins bad(String code, String detail) {
    return new Pins(fail(code, detail), null, null, null);
  }

  private static boolean collides(Map<String, String> seen, byte[] der) {
    String der16 = HexFormat.of().formatHex(der);
    String prev = seen.putIfAbsent(HexFormat.of().formatHex(Cose.kidOf(der)), der16);
    return prev != null && !prev.equals(der16);
  }

  private static boolean looksClassic(JsonNode node) {
    for (String key : CLASSIC_KEYS) {
      if (node.has(key)) {
        return true;
      }
    }
    return false;
  }

  private static Hex takeHex(String s, String tooLong) {
    if (s.length() > HEX_MAX) {
      return new Hex(null, tooLong);
    }
    if (s.length() % 2 != 0) {
      return new Hex(null, "hex-odd");
    }
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
        continue;
      }
      return new Hex(null, c >= 'A' && c <= 'F' ? "hex-not-lowercase" : "hex-not-hex");
    }
    try {
      return new Hex(HexFormat.of().parseHex(s), "");
    } catch (IllegalArgumentException e) {
      return new Hex(null, "hex-not-hex");
    }
  }

  private static String coseDetail(Exception err) {
    if (err instanceof Refusal refusal) {
      return refusal.getMessage();
    }
    return "cose-protected-header";
  }

  private static Envelope verifyEnvelope(JsonNode evidence, List<FullPin> pins, String contentType, Claims claims) {
    Object[] opened = openWrapper(evidence);
    if (opened[0] instanceof Hybrid.Result refused) {
      return new Envelope(refused, null);
    }
    Halves halves = openHalves((JsonNode) opened[0], (String) opened[1], contentType);
    if (halves.error != null) {
      return new Envelope(halves.error, null);
    }
    if (claims != null) {
      Hybrid.Result rejected = claims.check(halves.opened.classic.payload(), halves.opened.nested);
      if (rejected != null) {
        return new Envelope(rejected, null);
      }
    }
    Found chosen = findFull(halves.opened.classic.header(), halves.opened.pq.header(), pins);
    if (chosen.error != null) {
      return new Envelope(chosen.error, null);
    }
    Hybrid.Result verdict = verifyHalves(halves.opened.classic, halves.opened.pq, chosen.pin);
    if (!verdict.ok()) {
      return new Envelope(verdict, null);
    }
    return new Envelope(ok(), chosen.pin);
  }

  @FunctionalInterface
  private interface Claims {
    Hybrid.Result check(byte[] payload, JsonNode nested);
  }

  private static Object[] openWrapper(JsonNode evidence) {
    if (!obj(evidence)) {
      return new Object[] {fail("pq-suite-mismatch", "wrapper-type")};
    }
    if (!evidence.has("hybrid")) {
      return new Object[] {fail(looksClassic(evidence) ? "pq-signature-missing" : "pq-suite-mismatch", looksClassic(evidence) ? "legacy-object" : "wrapper-members")};
    }
    if (!PublicValue.sameNumber(evidence.get("hybrid"), 1)) {
      return new Object[] {fail("pq-suite-mismatch", "wrapper-version")};
    }
    if (evidence.has("checkpoint") && !evidence.has("receipt")) {
      return new Object[] {fail("pq-suite-mismatch", "wrapper-role")};
    }
    Iterator<String> names = evidence.fieldNames();
    while (names.hasNext()) {
      String key = names.next();
      if (!key.equals("hybrid") && !key.equals("receipt") && !key.equals("pqCoseHex")) {
        return new Object[] {fail("pq-suite-mismatch", "wrapper-members")};
      }
    }
    JsonNode nested = evidence.get("receipt");
    if (!obj(nested)) {
      return new Object[] {fail("pq-suite-mismatch", "wrapper-role")};
    }
    if (!evidence.has("pqCoseHex") || emptyText(evidence.get("pqCoseHex"))) {
      return new Object[] {fail("pq-signature-missing", "pq-absent")};
    }
    if (!evidence.get("pqCoseHex").isTextual()) {
      return new Object[] {fail("pq-signature-bad", "pq-hex-type")};
    }
    return new Object[] {nested, evidence.get("pqCoseHex").textValue()};
  }

  private static Halves openHalves(JsonNode nested, String pqHex, String contentType) {
    if (pqHex.length() > HEX_MAX) {
      return new Halves(null, fail("pq-signature-bad", "pq-hex-too-long"));
    }
    String classicHex = text(nested.get("coseHex"));
    if (classicHex == null || classicHex.isEmpty()) {
      return new Halves(null, fail("pq-suite-mismatch", "classic-hex-absent"));
    }
    if (classicHex.length() > HEX_MAX) {
      return new Halves(null, fail("pq-suite-mismatch", "classic-hex-too-long"));
    }
    Hex classicRaw = takeHex(classicHex, "classic-hex-too-long");
    if (!classicRaw.detail.isEmpty()) {
      return new Halves(null, fail("pq-suite-mismatch", classicRaw.detail));
    }
    byte[] classicBytes = classicRaw.bytes;
    if (BLINDED.equals(contentType)) {
      Kind kind = classify(classicRaw.bytes);
      if (!"other".equals(kind.name)) {
        classicBytes = kind.issued;
      }
    }
    Cose.Sign1 classic;
    try {
      classic = Cose.parseSign1(classicBytes);
    } catch (Refusal e) {
      return new Halves(null, fail("pq-suite-mismatch", coseDetail(e)));
    } catch (RuntimeException e) {
      return new Halves(null, fail("pq-suite-mismatch", "cose-protected-header"));
    }
    Hex pqRaw = takeHex(pqHex, "pq-hex-too-long");
    if (!pqRaw.detail.isEmpty()) {
      return new Halves(null, fail("pq-signature-bad", pqRaw.detail));
    }
    Cose.Sign1 pq;
    try {
      pq = Cose.parseSign1(pqRaw.bytes);
    } catch (Refusal e) {
      return new Halves(null, fail("pq-signature-bad", coseDetail(e)));
    } catch (RuntimeException e) {
      return new Halves(null, fail("pq-signature-bad", "cose-protected-header"));
    }
    String problem = profileProblem(classic.header(), pq.header(), classic.payload(), pq.payload(), classicBytes, contentType, false);
    if (!problem.isEmpty()) {
      return new Halves(null, fail("pq-suite-mismatch", problem));
    }
    return new Halves(new Opened(nested, classic, pq, classicBytes), null);
  }

  private static Found findFull(Cbor.CborMap classic, Cbor.CborMap pq, List<FullPin> pins) {
    byte[] ck = bytes(classic.get(4L));
    byte[] qk = bytes(pq.get(4L));
    if (ck == null || qk == null) {
      return new Found(null, fail("pq-suite-mismatch", "cose-protected-header"));
    }
    for (FullPin pin : pins) {
      if (Arrays.equals(Cose.kidOf(pin.ed), ck) && Arrays.equals(Cose.kidOf(pin.pq), qk)) {
        return new Found(pin, null);
      }
    }
    return new Found(null, fail("issuer-key-mismatch", "kid"));
  }

  private static Hybrid.Result verifyHalves(Cose.Sign1 classic, Cose.Sign1 pq, FullPin chosen) {
    if (pq.signature().length != PQ_SIG) {
      return fail("pq-signature-bad", "pq-signature-length");
    }
    if (classic.signature().length != 64) {
      return fail("classic-signature-bad", "classic-signature-length");
    }
    if (!edVerify(chosen.ed, Cose.sigStructure(classic.protectedBytes(), classic.payload()), classic.signature())) {
      return fail("classic-signature-bad", "classic-verify");
    }
    if (!pqVerify(chosen.pq, Cose.sigStructure(pq.protectedBytes(), pq.payload()), pq.signature())) {
      return fail("pq-signature-bad", "pq-verify");
    }
    return ok();
  }

  private static boolean edVerify(byte[] der, byte[] tbs, byte[] sig) {
    if (!PublicValue.canonicalSpki(der, false) || sig == null || sig.length != 64) {
      return false;
    }
    try {
      Ed25519Signer signer = new Ed25519Signer();
      signer.init(false, new Ed25519PublicKeyParameters(der, PublicValue.ED25519_PREFIX.length));
      signer.update(tbs, 0, tbs.length);
      return signer.verifySignature(sig);
    } catch (RuntimeException e) {
      return false;
    }
  }

  private static boolean pqVerify(byte[] der, byte[] tbs, byte[] sig) {
    if (!PublicValue.canonicalSpki(der, true) || sig == null) {
      return false;
    }
    try {
      byte[] raw = Arrays.copyOfRange(der, PublicValue.MLDSA87_PREFIX.length, der.length);
      MLDSAPublicKeyParameters pub = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, raw);
      MLDSASigner signer = new MLDSASigner();
      signer.init(false, pub);
      signer.update(tbs, 0, tbs.length);
      return signer.verifySignature(sig);
    } catch (RuntimeException e) {
      return false;
    }
  }

  private static String profileProblem(
      Cbor.CborMap classic, Cbor.CborMap pq, byte[] classicPayload, byte[] pqPayload, byte[] classicBytes, String contentType, boolean kbt) {
    String problem = kbt ? kbtLabelProblem(classic) : labelProblem(classic, false);
    if (problem.isEmpty()) {
      problem = labelProblem(pq, true);
    }
    if (!problem.isEmpty()) {
      return problem;
    }
    if (!longEq(classic, 1L, -19L)) {
      return "classic-alg";
    }
    if (!longEq(pq, 1L, -50L)) {
      return "pq-alg";
    }
    if (!contentType.equals(classic.get(3L)) || !contentType.equals(pq.get(3L))) {
      return "content-type";
    }
    if (BLINDED.equals(contentType) && (!longEq(classic, 16L, SD_CWT) || !longEq(classic, 170L, SD_ALG))) {
      return "protected-label";
    }
    if (!Arrays.equals(classicPayload, pqPayload)) {
      return "payload";
    }
    return pairProblem(pq, Cose.digest("SHA-384", classicBytes));
  }

  private static String labelProblem(Cbor.CborMap header, boolean pq) {
    Object cty = header.get(3L);
    if (!pq && "application/cedulon-receipt+cbor".equals(cty) && (header.has(16L) || header.has(13L))) {
      return "protected-label";
    }
    boolean blinded = BLINDED.equals(cty);
    boolean sawPair = false;
    for (Cbor.Pair entry : header.pairs()) {
      Object key = entry.key();
      if (key instanceof Long label) {
        long n = label;
        if (n == 1 || n == 2 || n == 3 || n == 4 || (blinded && (n == 16 || n == 170))) {
          continue;
        }
        return "protected-label";
      }
      if (PAIR.equals(key)) {
        sawPair = true;
        if (!pq) {
          return "classic-pair-label";
        }
        continue;
      }
      return "protected-label";
    }
    if (pq && !sawPair) {
      return "pair-missing";
    }
    return "";
  }

  private static String kbtLabelProblem(Cbor.CborMap header) {
    for (Cbor.Pair entry : header.pairs()) {
      Object key = entry.key();
      if (key instanceof Long label) {
        long n = label;
        if (n == 1 || n == 2 || n == 3 || n == 4 || n == 13) {
          continue;
        }
        if (n == 16 && Long.valueOf(KBT_TYP).equals(entry.value())) {
          continue;
        }
        return "protected-label";
      }
      if (PAIR.equals(key)) {
        return "classic-pair-label";
      }
      return "protected-label";
    }
    return "";
  }

  private static String pairProblem(Cbor.CborMap header, byte[] digest) {
    Object value = header.get(PAIR);
    if (!header.has(PAIR)) {
      return "pair-missing";
    }
    if (!(value instanceof List<?> arr) || arr.size() != 3 || !Long.valueOf(1L).equals(arr.get(0))) {
      return "pair-value";
    }
    if (!(arr.get(1) instanceof List<?> algs) || algs.size() != 2 || !Long.valueOf(-19L).equals(algs.get(0)) || !Long.valueOf(-50L).equals(algs.get(1))) {
      return "pair-value";
    }
    byte[] got = bytes(arr.get(2));
    if (got == null || got.length != digest.length || !Arrays.equals(got, digest)) {
      return got == null || got.length != digest.length ? "pair-value" : "pair-digest";
    }
    return "";
  }

  private static Hybrid.Result verifyExtract(JsonNode evidence, JsonNode policy, Map<String, Hybrid.Pair> named, String contentType, boolean rail) {
    Pins pins = resolveFull(policy, named);
    if (pins.error != null) {
      return pins.error;
    }
    if (!obj(evidence)) {
      return fail("pq-suite-mismatch", "wrapper-type");
    }
    Iterator<String> names = evidence.fieldNames();
    while (names.hasNext()) {
      String key = names.next();
      if (!key.equals("body") && !key.equals("signature") && !key.equals("publicKeyPem") && !key.equals("pqCoseHex")) {
        return fail("pq-suite-mismatch", "wrapper-members");
      }
    }
    if (!evidence.has("pqCoseHex") || !evidence.has("signature")) {
      return fail("pq-signature-missing", "legacy-object");
    }
    JsonNode pqNode = evidence.get("pqCoseHex");
    if (!pqNode.isTextual()) {
      return fail("pq-signature-bad", "pq-hex-type");
    }
    String pqHex = pqNode.textValue();
    if (pqHex.isEmpty()) {
      return fail("pq-signature-missing", "pq-absent");
    }
    if (pqHex.length() > HEX_MAX) {
      return fail("pq-signature-bad", "pq-hex-too-long");
    }
    String signature = text(evidence.get("signature"));
    if (signature == null) {
      return fail("classic-signature-bad", "classic-signature-type");
    }
    String carriedPem = text(evidence.get("publicKeyPem"));
    if (carriedPem == null) {
      return fail("issuer-key-mismatch", "carried-key");
    }
    byte[] carried = PublicValue.spkiDer(carriedPem);
    if (carried == null || !PublicValue.canonicalSpki(carried, false)) {
      return fail("issuer-key-mismatch", "carried-key");
    }
    JsonNode body = evidence.get("body");
    String shape = rail ? railShape(body) : effectShape(body);
    if (!shape.isEmpty()) {
      return fail("pq-suite-mismatch", shape);
    }
    String payloadText;
    try {
      payloadText = jcs(body);
    } catch (Jcs e) {
      return fail("pq-suite-mismatch", e.getMessage());
    }
    byte[] anchored = anchored(body, signature, carried);
    if (anchored == null) {
      return fail("pq-suite-mismatch", "anchored-octets");
    }
    byte[] payload = payloadText.getBytes(StandardCharsets.UTF_8);
    byte[] classicSig = decodeB64(signature);
    if (classicSig == null) {
      return fail("classic-signature-bad", "classic-signature-length");
    }
    Hex pqRaw = takeHex(pqHex, "pq-hex-too-long");
    if (!pqRaw.detail.isEmpty()) {
      return fail("pq-signature-bad", pqRaw.detail);
    }
    Cose.Sign1 pq;
    try {
      pq = Cose.parseSign1(pqRaw.bytes);
    } catch (Exception e) {
      return fail("pq-signature-bad", coseDetail(e));
    }
    String problem = extractProfile(pq.header(), pq.payload(), payload, anchored, contentType);
    if (!problem.isEmpty()) {
      return fail("pq-suite-mismatch", problem);
    }
    byte[] pqKid = bytes(pq.header().get(4L));
    if (pqKid == null) {
      return fail("pq-suite-mismatch", "cose-protected-header");
    }
    FullPin chosen = null;
    for (FullPin pin : pins.pins) {
      if (Arrays.equals(Cose.kidOf(pin.ed), Cose.kidOf(carried)) && Arrays.equals(Cose.kidOf(pin.pq), pqKid)) {
        chosen = pin;
        break;
      }
    }
    if (chosen == null || !Arrays.equals(chosen.ed, carried)) {
      return fail("issuer-key-mismatch", "kid");
    }
    if (pq.signature().length != PQ_SIG) {
      return fail("pq-signature-bad", "pq-signature-length");
    }
    if (classicSig.length != 64) {
      return fail("classic-signature-bad", "classic-signature-length");
    }
    if (!edVerify(chosen.ed, payload, classicSig)) {
      return fail("classic-signature-bad", "classic-verify");
    }
    if (!pqVerify(chosen.pq, Cose.sigStructure(pq.protectedBytes(), pq.payload()), pq.signature())) {
      return fail("pq-signature-bad", "pq-verify");
    }
    return ok();
  }

  private static String extractProfile(Cbor.CborMap header, byte[] pqPayload, byte[] payload, byte[] anchored, String contentType) {
    boolean saw = false;
    for (Cbor.Pair entry : header.pairs()) {
      Object key = entry.key();
      if (key instanceof Long label && (label == 1L || label == 3L || label == 4L)) {
        continue;
      }
      if (PAIR.equals(key)) {
        saw = true;
        continue;
      }
      return "protected-label";
    }
    if (!saw) {
      return "pair-missing";
    }
    if (!longEq(header, 1L, -50L)) {
      return "pq-alg";
    }
    if (!contentType.equals(header.get(3L))) {
      return "content-type";
    }
    if (!Arrays.equals(pqPayload, payload)) {
      return "payload";
    }
    return pairProblem(header, Cose.digest("SHA-384", anchored));
  }

  private static String railShape(JsonNode body) {
    if (!obj(body)) {
      return "missing-extract-body";
    }
    for (String field : new String[] {"accountId", "railId", "windowStartMs", "windowEndMs", "settlements"}) {
      if (!body.has(field)) {
        return "missing-extract-" + field;
      }
    }
    if (text(body.get("accountId")) == null) {
      return "missing-extract-accountId";
    }
    if (text(body.get("railId")) == null) {
      return "missing-extract-railId";
    }
    if (!isNumber(body.get("windowStartMs"))) {
      return "missing-extract-windowStartMs";
    }
    Long start = safeLong(body.get("windowStartMs"));
    if (start == null) {
      return "malformed-extract-windowStartMs";
    }
    if (!isNumber(body.get("windowEndMs"))) {
      return "missing-extract-windowEndMs";
    }
    Long end = safeLong(body.get("windowEndMs"));
    if (end == null) {
      return "malformed-extract-windowEndMs";
    }
    if (end <= start) {
      return "malformed-extract-window";
    }
    JsonNode rows = body.get("settlements");
    if (rows == null || !rows.isArray()) {
      return "missing-extract-settlements";
    }
    for (JsonNode row : rows) {
      if (!obj(row)) {
        return "renamed-settlement-ref";
      }
      for (String field : new String[] {"ref", "amount", "currency", "timestampMs"}) {
        if (!row.has(field)) {
          return "renamed-settlement-" + field;
        }
      }
      if (text(row.get("ref")) == null) {
        return "renamed-settlement-ref";
      }
      String amount = text(row.get("amount"));
      if (amount == null || !AMOUNT.matcher(amount).matches()) {
        return "renamed-settlement-amount";
      }
      if (text(row.get("currency")) == null) {
        return "renamed-settlement-currency";
      }
      if (!isNumber(row.get("timestampMs"))) {
        return "renamed-settlement-timestampMs";
      }
      if (safeLong(row.get("timestampMs")) == null) {
        return "malformed-settlement-timestampMs";
      }
      if (row.has("beneficiary") && text(row.get("beneficiary")) == null) {
        return "malformed-settlement-beneficiary";
      }
    }
    if (body.has("clockSkewMs")) {
      Long skew = safeLong(body.get("clockSkewMs"));
      if (skew == null || skew < 0) {
        return "malformed-extract-clockSkewMs";
      }
    }
    return "";
  }

  private static String effectShape(JsonNode body) {
    if (!obj(body)) {
      return "missing-extract-body";
    }
    String extra = unknownEffect(body, List.of("deciderId", "channelId", "windowStartMs", "windowEndMs", "effects"));
    if (!extra.isEmpty()) {
      return extra;
    }
    for (String field : new String[] {"deciderId", "channelId", "windowStartMs", "windowEndMs", "effects"}) {
      if (!body.has(field)) {
        return "missing-extract-" + field;
      }
    }
    String decider = text(body.get("deciderId"));
    if (decider == null || decider.isEmpty()) {
      return "missing-extract-deciderId";
    }
    String channel = text(body.get("channelId"));
    if (channel == null || channel.isEmpty()) {
      return "missing-extract-channelId";
    }
    Long start = safeLong(body.get("windowStartMs"));
    Long end = safeLong(body.get("windowEndMs"));
    if (start == null) {
      return "malformed-extract-windowStartMs";
    }
    if (end == null) {
      return "malformed-extract-windowEndMs";
    }
    if (end <= start) {
      return "malformed-extract-window";
    }
    JsonNode rows = body.get("effects");
    if (rows == null || !rows.isArray()) {
      return "missing-extract-effects";
    }
    for (JsonNode row : rows) {
      if (!obj(row)) {
        return "renamed-effect-ref";
      }
      extra = unknownEffect(row, List.of("ref", "effectHash", "effectClass", "timestampMs", "actor"));
      if (!extra.isEmpty()) {
        return extra;
      }
      for (String field : new String[] {"ref", "effectHash", "effectClass", "timestampMs"}) {
        if (!row.has(field)) {
          return "renamed-effect-" + field;
        }
      }
      String ref = text(row.get("ref"));
      if (ref == null || ref.isEmpty()) {
        return "empty-effect-ref";
      }
      String hash = text(row.get("effectHash"));
      if (hash == null || !HASH.matcher(hash).matches()) {
        return "malformed-effect-hash";
      }
      String effectClass = text(row.get("effectClass"));
      if (effectClass == null || effectClass.isEmpty()) {
        return "renamed-effect-effectClass";
      }
      Long ts = safeLong(row.get("timestampMs"));
      if (ts == null) {
        return "malformed-effect-timestampMs";
      }
      if (row.has("actor") && text(row.get("actor")) == null) {
        return "malformed-effect-actor";
      }
      if (ts < start || ts >= end) {
        return "effect-outside-window";
      }
    }
    return "";
  }

  /** The first unknown member is the one {@code Object.keys} names. Integer indices come first. */
  private static String unknownEffect(JsonNode rec, List<String> allowed) {
    List<String> indices = new ArrayList<>();
    List<String> rest = new ArrayList<>();
    Iterator<String> names = rec.fieldNames();
    while (names.hasNext()) {
      String key = names.next();
      if (allowed.contains(key)) {
        continue;
      }
      if (arrayIndex(key) != null) {
        indices.add(key);
      } else {
        rest.add(key);
      }
    }
    if (!indices.isEmpty()) {
      indices.sort((left, right) -> Long.compare(arrayIndex(left), arrayIndex(right)));
      return "unknown-effect-field-" + indices.get(0);
    }
    if (!rest.isEmpty()) {
      return "unknown-effect-field-" + rest.get(0);
    }
    return "";
  }

  /** A canonical decimal in {@code [0, 2^32-2]}, the ECMAScript array-index range. */
  private static Long arrayIndex(String key) {
    if (key.isEmpty() || (key.length() > 1 && key.charAt(0) == '0')) {
      return null;
    }
    for (int i = 0; i < key.length(); i++) {
      char c = key.charAt(i);
      if (c < '0' || c > '9') {
        return null;
      }
    }
    try {
      long n = Long.parseLong(key);
      if (n >= 4294967295L) {
        return null;
      }
      return n;
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private static boolean isNumber(JsonNode node) {
    return node != null && node.isNumber();
  }

  private static Long safeLong(JsonNode node) {
    if (!isNumber(node) || !node.isIntegralNumber()) {
      return null;
    }
    BigInteger bi;
    try {
      bi = node.bigIntegerValue();
    } catch (RuntimeException e) {
      return null;
    }
    if (bi.compareTo(MAX_SAFE) > 0 || bi.compareTo(MAX_SAFE.negate()) < 0) {
      return null;
    }
    return bi.longValue();
  }

  private static byte[] decodeB64(String s) {
    try {
      return Base64.getDecoder().decode(s);
    } catch (IllegalArgumentException ignored) {
      int mod = s.length() % 4;
      if (mod == 0 || mod == 1) {
        return null;
      }
      try {
        return Base64.getDecoder().decode(s + "====".substring(mod));
      } catch (IllegalArgumentException e) {
        return null;
      }
    }
  }

  private static byte[] anchored(JsonNode body, String signature, byte[] der) {
    byte[] sig = decodeB64(signature);
    if (sig == null) {
      return null;
    }
    ObjectNode node = JsonNodeFactory.instance.objectNode();
    node.set("body", body);
    node.put("signature", Base64.getEncoder().encodeToString(sig));
    node.put("spki", Base64.getEncoder().encodeToString(der));
    try {
      return jcs(node).getBytes(StandardCharsets.UTF_8);
    } catch (Jcs e) {
      return null;
    }
  }

  private static String jcs(JsonNode v) {
    if (v == null || v.isNull() || v.isMissingNode()) {
      return "null";
    }
    if (v.isBoolean()) {
      return v.booleanValue() ? "true" : "false";
    }
    if (v.isTextual()) {
      return jcsString(v.textValue());
    }
    if (v.isNumber()) {
      Long n = safeLong(v);
      if (n == null) {
        throw new Jcs("non-finite-number");
      }
      return Long.toString(n);
    }
    if (v.isArray()) {
      StringBuilder out = new StringBuilder("[");
      for (int i = 0; i < v.size(); i++) {
        if (i > 0) {
          out.append(',');
        }
        out.append(jcs(v.get(i)));
      }
      return out.append(']').toString();
    }
    if (v.isObject()) {
      List<String> keys = new ArrayList<>();
      v.fieldNames().forEachRemaining(keys::add);
      keys.sort(String::compareTo);
      StringBuilder out = new StringBuilder("{");
      for (int i = 0; i < keys.size(); i++) {
        if (i > 0) {
          out.append(',');
        }
        out.append(jcsString(keys.get(i))).append(':').append(jcs(v.get(keys.get(i))));
      }
      return out.append('}').toString();
    }
    throw new Jcs("unencodable");
  }

  private static String jcsString(String s) {
    StringBuilder out = new StringBuilder(s.length() + 2);
    out.append('"');
    for (int i = 0; i < s.length(); ) {
      int cp = s.codePointAt(i);
      if (cp >= 0xD800 && cp <= 0xDFFF) {
        throw new Jcs("lone-surrogate");
      }
      if (cp == '"' || cp == '\\') {
        out.append('\\').append((char) cp);
      } else if (cp == '\b') {
        out.append("\\b");
      } else if (cp == '\f') {
        out.append("\\f");
      } else if (cp == '\n') {
        out.append("\\n");
      } else if (cp == '\r') {
        out.append("\\r");
      } else if (cp == '\t') {
        out.append("\\t");
      } else if (cp < 0x20) {
        out.append(String.format("\\u%04x", cp));
      } else {
        out.appendCodePoint(cp);
      }
      i += Character.charCount(cp);
    }
    return out.append('"').toString();
  }

  private static Hybrid.Result verifyWrapped(
      JsonNode evidence, JsonNode policy, Map<String, Hybrid.Pair> named, String contentType, Set<String> allowed, Claims claims) {
    Pins pins = resolveFull(policy, named);
    if (pins.error != null) {
      return pins.error;
    }
    if (!obj(evidence)) {
      return fail("pq-suite-mismatch", "wrapper-type");
    }
    if (evidence.has("hybrid") && obj(evidence.get("receipt"))) {
      Iterator<String> names = evidence.get("receipt").fieldNames();
      while (names.hasNext()) {
        if (!allowed.contains(names.next())) {
          return fail("pq-suite-mismatch", "wrapper-members");
        }
      }
    }
    return verifyEnvelope(evidence, pins.pins, contentType, claims).result;
  }

  private static Hybrid.Result manifestClaims(byte[] payload, JsonNode nested) {
    return manifestPayload(payload) ? null : fail("pq-suite-mismatch", "claims");
  }

  private static boolean manifestPayload(byte[] payload) {
    Object decoded;
    try {
      decoded = Cbor.decode(payload);
    } catch (Refusal e) {
      return false;
    }
    if (!(decoded instanceof Cbor.CborMap m)) {
      return false;
    }
    for (long label : new long[] {-70201L, -70202L, -70203L, -70204L, -70205L}) {
      if (!(m.get(label) instanceof String)) {
        return false;
      }
    }
    if (!(m.get(-70206L) instanceof Long exp) || exp < 0 || exp > Cbor.MAX_SAFE) {
      return false;
    }
    if (!m.has(-70207L)) {
      return false;
    }
    Object ap2 = m.get(-70207L);
    if (ap2 != Cbor.Null.INSTANCE && !(ap2 instanceof String)) {
      return false;
    }
    return !m.has(-70208L) || m.get(-70208L) instanceof String;
  }

  private static Hybrid.Result decisionClaims(byte[] payload, JsonNode nested) {
    Map<String, Object> signed = decisionFrom(payload);
    JsonNode presented = nested == null ? null : nested.get("claims");
    if (signed == null || !obj(presented) || presented.size() != DECISION_NAMES.length) {
      return fail("pq-suite-mismatch", "claims");
    }
    for (String name : DECISION_NAMES) {
      if (!presented.has(name) || !sameValue(signed.get(name), presented.get(name))) {
        return fail("pq-suite-mismatch", "claims");
      }
    }
    return null;
  }

  private static Map<String, Object> decisionFrom(byte[] payload) {
    Object decoded;
    try {
      decoded = Cbor.decode(payload);
    } catch (Refusal e) {
      return null;
    }
    if (!(decoded instanceof Cbor.CborMap m)) {
      return null;
    }
    Map<String, Object> out = new HashMap<>();
    long[] labels = {-70501L, -70502L, -70503L, -70504L, -70507L, -70511L};
    String[] names = {"decider", "subject", "requestHash", "policyHash", "reasonCode", "nonce"};
    for (int i = 0; i < names.length; i++) {
      if (!(m.get(labels[i]) instanceof String s)) {
        return null;
      }
      out.put(names[i], s);
    }
    long[] optional = {-70505L, -70508L, -70509L, -70512L, -70513L};
    String[] optionalNames = {"inputsHash", "ref", "effectHash", "prevRecordHash", "effectClass"};
    for (int i = 0; i < optional.length; i++) {
      TextField field = cborTextOrNull(m, optional[i]);
      if (!field.ok) {
        return null;
      }
      out.put(optionalNames[i], field.text);
    }
    if (!(m.get(-70506L) instanceof String decision) || (!decision.equals("allow") && !decision.equals("deny") && !decision.equals("defer"))) {
      return null;
    }
    out.put("decision", decision);
    if (!(m.get(-70510L) instanceof Long ts) || ts < 0 || ts > Cbor.MAX_SAFE) {
      return null;
    }
    out.put("timestampMs", ts);
    if (!HASH.matcher((String) out.get("requestHash")).matches() || !HASH.matcher((String) out.get("policyHash")).matches()) {
      return null;
    }
    for (String name : new String[] {"inputsHash", "effectHash", "prevRecordHash"}) {
      Object value = out.get(name);
      if (value instanceof String s && !HASH.matcher(s).matches()) {
        return null;
      }
    }
    if (decision.equals("allow")) {
      Object ref = out.get("ref");
      Object effectClass = out.get("effectClass");
      if (!(ref instanceof String refText) || refText.isEmpty() || out.get("effectHash") == null || !(effectClass instanceof String classText) || classText.isEmpty()) {
        return null;
      }
    } else if (out.get("effectHash") != null) {
      return null;
    }
    return out;
  }

  private static boolean sameValue(Object signed, JsonNode presented) {
    if (signed == null) {
      return presented == null || presented.isNull();
    }
    if (signed instanceof String s) {
      return presented != null && presented.isTextual() && s.equals(presented.textValue());
    }
    if (signed instanceof Long n) {
      Long got = safeLong(presented);
      return got != null && got.longValue() == n;
    }
    if (signed instanceof Boolean b) {
      return presented != null && presented.isBoolean() && presented.booleanValue() == b;
    }
    return false;
  }

  private static Hybrid.Result verifySibling(JsonNode evidence, JsonNode policy, Map<String, Hybrid.Pair> named, boolean inclusion, String contentType) {
    Pins pins = resolveFull(policy, named);
    if (pins.error != null) {
      return pins.error;
    }
    if (!obj(evidence)) {
      return fail("pq-suite-mismatch", "wrapper-type");
    }
    Set<String> memberSet = Set.of(inclusion ? INCLUSION_MEMBERS : COUNTER_MEMBERS);
    String policyMember = inclusion ? "witnessPolicy" : "payeePolicy";
    ObjectNode members = JsonNodeFactory.instance.objectNode();
    Iterator<String> names = evidence.fieldNames();
    while (names.hasNext()) {
      String key = names.next();
      if (TRUST.contains(key) || key.equals(policyMember)) {
        return fail("pq-suite-mismatch", "wrapper-members");
      }
      if (memberSet.contains(key)) {
        members.set(key, evidence.get(key));
      }
    }
    if (!inclusion) {
      String bounded = text(members.get("coseHex"));
      if (bounded != null && bounded.length() > HEX_MAX) {
        return fail("pq-suite-mismatch", "classic-hex-too-long");
      }
    }
    String classicName = inclusion ? "coseHex" : "counterCoseHex";
    String pqName = inclusion ? "witnessPqCoseHex" : "counterPqCoseHex";
    String classicHex = text(members.get(classicName));
    if (classicHex == null || classicHex.isEmpty()) {
      return fail("pq-suite-mismatch", "classic-hex-absent");
    }
    if (!members.has(pqName)) {
      return fail("pq-signature-missing", "legacy-object");
    }
    JsonNode pqNode = members.get(pqName);
    if (emptyText(pqNode)) {
      return fail("pq-signature-missing", "pq-absent");
    }
    if (!pqNode.isTextual()) {
      return fail("pq-signature-bad", "pq-hex-type");
    }
    ObjectNode wrapper = JsonNodeFactory.instance.objectNode();
    wrapper.put("hybrid", 1);
    wrapper.putObject("receipt").put("coseHex", classicHex);
    wrapper.put("pqCoseHex", pqNode.textValue());
    Envelope verdict = verifyEnvelope(wrapper, pins.pins, contentType, null);
    if (!verdict.result.ok()) {
      return verdict.result;
    }
    boolean classicOk = inclusion ? inclusionClassic(members, verdict.pin) : counterClassic(members, verdict.pin);
    return classicOk ? ok() : fail("classic-signature-bad", "classic-record");
  }

  private static boolean inclusionClassic(JsonNode members, FullPin pin) {
    String carriedPem = text(members.get("issuerPublicKeyPem"));
    if (carriedPem == null) {
      return false;
    }
    if (members.has("alg") && !RFC9162.equals(text(members.get("alg")))) {
      return false;
    }
    byte[] carried = PublicValue.spkiDer(carriedPem);
    if (carried == null || !PublicValue.canonicalSpki(carried, false) || !Arrays.equals(carried, pin.ed)) {
      return false;
    }
    String coseHex = text(members.get("coseHex"));
    if (coseHex == null) {
      return false;
    }
    Hex raw = takeHex(coseHex, "classic-hex-too-long");
    if (!raw.detail.isEmpty()) {
      return false;
    }
    Cose.Sign1 msg;
    try {
      msg = Cose.parseSign1(raw.bytes);
    } catch (Exception e) {
      return false;
    }
    if (!edVerify(pin.ed, Cose.sigStructure(msg.protectedBytes(), msg.payload()), msg.signature())) {
      return false;
    }
    if (!INCLUSION.equals(msg.header().get(3L))) {
      return false;
    }
    Object decoded;
    try {
      decoded = Cbor.decode(msg.payload());
    } catch (Refusal e) {
      return false;
    }
    if (!(decoded instanceof Cbor.CborMap payload)) {
      return false;
    }
    if (!(payload.get(1L) instanceof String statement) || !(payload.get(2L) instanceof Long index) || !(payload.get(3L) instanceof String head)) {
      return false;
    }
    if (index < 0 || !HASH.matcher(statement).matches() || !HASH.matcher(head).matches()) {
      return false;
    }
    if (!statement.equals(text(members.get("statementHash"))) || !sameValue(index, members.get("index")) || !head.equals(text(members.get("treeHead")))) {
      return false;
    }
    int n = payload.pairs().size();
    if (n == 3) {
      return !payload.has(4L) && !payload.has(5L) && !members.has("alg") && !members.has("treeSize");
    }
    if (n != 5) {
      return false;
    }
    if (!(payload.get(4L) instanceof Long size) || !RFC9162.equals(payload.get(5L)) || size < 1 || size > 0xffffffffL) {
      return false;
    }
    return RFC9162.equals(text(members.get("alg"))) && sameValue(size, members.get("treeSize"));
  }

  private static boolean counterClassic(JsonNode members, FullPin pin) {
    if (!"cose".equals(text(members.get("encoding")))) {
      return false;
    }
    String counterHex = text(members.get("counterCoseHex"));
    String coseHex = text(members.get("coseHex"));
    if (counterHex == null || coseHex == null || counterHex.isEmpty() || coseHex.isEmpty()) {
      return false;
    }
    Hex raw = takeHex(counterHex, "classic-hex-too-long");
    if (!raw.detail.isEmpty()) {
      return false;
    }
    Cose.Sign1 msg;
    try {
      msg = Cose.parseSign1(raw.bytes);
    } catch (Exception e) {
      return false;
    }
    if (!edVerify(pin.ed, Cose.sigStructure(msg.protectedBytes(), msg.payload()), msg.signature()) || !COUNTER.equals(msg.header().get(3L))) {
      return false;
    }
    Object decoded;
    try {
      decoded = Cbor.decode(msg.payload());
    } catch (Refusal e) {
      return false;
    }
    if (!(decoded instanceof Cbor.CborMap payload)) {
      return false;
    }
    byte[] bound = bytes(payload.get(-70401L));
    Hex issuer = takeHex(coseHex, "classic-hex-too-long");
    return bound != null && issuer.detail.isEmpty() && Arrays.equals(bound, issuer.bytes);
  }

  private static Hybrid.Result prepareClassic(JsonNode evidence) {
    if (!obj(evidence.get("receipt"))) {
      return ok();
    }
    JsonNode receipt = evidence.get("receipt");
    Iterator<Map.Entry<String, JsonNode>> fields = receipt.fields();
    while (fields.hasNext()) {
      Map.Entry<String, JsonNode> field = fields.next();
      String key = field.getKey();
      if (!key.equals("claims") && !key.equals("coseHex") && !key.equals("publicKeyPem") && !key.equals("signature")) {
        return blank("dispute-shape");
      }
      if ((key.equals("publicKeyPem") || key.equals("signature")) && !field.getValue().isTextual()) {
        return blank("dispute-shape");
      }
    }
    return ok();
  }

  private static Hybrid.Result verifyOpening(JsonNode opening, List<List<FullPin>> groups, List<String> held) {
    Hybrid.Result prepared = prepareClassic(opening);
    if (!prepared.ok()) {
      return prepared;
    }
    Envelope verdict = underRoots(opening, groups, OPENING);
    if (!verdict.result.ok()) {
      return verdict.result;
    }
    return finishOpening(opening, verdict.pin, held).result;
  }

  private static Envelope underRoots(JsonNode evidence, List<List<FullPin>> groups, String contentType) {
    Hybrid.Result last = fail("issuer-key-mismatch", "kid");
    for (List<FullPin> group : groups) {
      Envelope verdict = verifyEnvelope(evidence, group, contentType, null);
      if (verdict.result.ok()) {
        return verdict;
      }
      if (!"issuer-key-mismatch".equals(verdict.result.code()) || !"kid".equals(verdict.result.detail())) {
        return verdict;
      }
      last = verdict.result;
    }
    return new Envelope(last, null);
  }

  private record Finished(Dispute.OpeningClaims body, byte[] raw, Hybrid.Result result) {}

  private static Finished finishOpening(JsonNode opening, FullPin pin, List<String> held) {
    if (!obj(opening.get("receipt"))) {
      return new Finished(null, null, blank("dispute-shape"));
    }
    String coseHex = text(opening.get("receipt").get("coseHex"));
    if (coseHex == null) {
      return new Finished(null, null, blank("dispute-shape"));
    }
    Read read = readCose(coseHex, OPENING);
    if (!read.code.isEmpty()) {
      return new Finished(null, null, blank(read.code));
    }
    Dispute.OpeningClaims signed;
    try {
      signed = Dispute.openingPayload(read.msg.payload());
    } catch (Refusal e) {
      return new Finished(null, null, blank(e.getMessage()));
    }
    try {
      Dispute.OpeningClaims presented = Dispute.normalizeOpening(opening.get("receipt").get("claims"), true);
      if (!presented.equals(signed)) {
        return new Finished(null, null, blank("dispute-shape"));
      }
    } catch (Refusal e) {
      return new Finished(null, null, blank("dispute-shape"));
    }
    String thumb = Dispute.thumb(pin.edPem);
    if (thumb == null || !thumb.equals(signed.opener())) {
      return new Finished(null, null, blank("opener-mismatch"));
    }
    Set<String> heldSet = new HashSet<>(held);
    for (String item : signed.hashes()) {
      if (!heldSet.contains(item)) {
        return new Finished(null, null, blank("receipt-unheld"));
      }
    }
    return new Finished(signed, read.raw, ok());
  }

  private record Read(Cose.Sign1 msg, byte[] raw, String code) {}

  private static Read readCose(String coseHex, String contentType) {
    if (coseHex.length() > HEX_MAX) {
      return new Read(null, null, "cbor-too-large");
    }
    Hex raw = takeHex(coseHex, "cbor-too-large");
    if (!raw.detail.isEmpty()) {
      return new Read(null, null, raw.detail);
    }
    Cose.Sign1 msg;
    try {
      msg = Cose.parseSign1(raw.bytes);
    } catch (Exception e) {
      return new Read(null, null, coseDetail(e));
    }
    if (!contentType.equals(msg.header().get(3L))) {
      return new Read(null, null, "dispute-shape");
    }
    return new Read(msg, raw.bytes, "");
  }

  private static Hybrid.Result verifyRetention(JsonNode statement, JsonNode disclosure, List<FullPin> pins) {
    Hybrid.Result prepared = prepareClassic(statement);
    if (!prepared.ok()) {
      return prepared;
    }
    Envelope verdict = verifyEnvelope(statement, pins, RETENTION, null);
    if (!verdict.result.ok()) {
      return verdict.result;
    }
    String coseHex = disclosureCose(disclosure);
    if (coseHex == null) {
      return blank("dispute-shape");
    }
    Disclosed disclosed = readDisclosure(coseHex);
    if (!disclosed.code.isEmpty()) {
      return blank(disclosed.code);
    }
    return retentionAgainst(statement, verdict.pin, disclosed.body, disclosed.digest);
  }

  private static String disclosureCose(JsonNode disclosure) {
    if (!obj(disclosure) || !obj(disclosure.get("receipt"))) {
      return null;
    }
    return text(disclosure.get("receipt").get("coseHex"));
  }

  private record Disclosed(Dispute.DisclosureClaims body, String digest, String code) {}

  private static Disclosed readDisclosure(String coseHex) {
    Read read = readCose(coseHex, DISCLOSURE);
    if (!read.code.isEmpty()) {
      return new Disclosed(null, "", read.code);
    }
    try {
      Dispute.DisclosureClaims body = Dispute.disclosurePayload(read.msg.payload(), false);
      return new Disclosed(body, HexFormat.of().formatHex(Cose.digest("SHA-256", read.raw)), "");
    } catch (Refusal e) {
      return new Disclosed(null, "", "dispute-shape");
    }
  }

  private static Hybrid.Result retentionAgainst(JsonNode statement, FullPin pin, Dispute.DisclosureClaims disclosed, String digest) {
    if (!obj(statement.get("receipt"))) {
      return blank("dispute-shape");
    }
    String coseHex = text(statement.get("receipt").get("coseHex"));
    if (coseHex == null) {
      return blank("dispute-shape");
    }
    Read read = readCose(coseHex, RETENTION);
    if (!read.code.isEmpty()) {
      return blank(read.code);
    }
    Dispute.RetentionClaims decoded;
    try {
      decoded = Dispute.retentionPayload(read.msg.payload());
    } catch (Refusal e) {
      return blank(e.getMessage());
    }
    try {
      Dispute.RetentionClaims presented = Dispute.normalizeRetention(statement.get("receipt").get("claims"), true);
      if (!presented.equals(decoded)) {
        return blank("dispute-shape");
      }
    } catch (Refusal e) {
      return blank("dispute-shape");
    }
    if (!decoded.id().equals(disclosed.id())) {
      return blank("retention-dispute-mismatch");
    }
    String thumb = Dispute.thumb(pin.edPem);
    if (!decoded.thumb().equals(disclosed.recipient()) || thumb == null || !thumb.equals(decoded.thumb())) {
      return blank("retention-thumbprint-mismatch");
    }
    if (!Dispute.sameHash(decoded.digest(), digest)) {
      return blank("retention-record-hash");
    }
    if (decoded.until() > disclosed.until()) {
      return blank("retention-until-exceeded");
    }
    Set<String> names = new HashSet<>();
    for (Dispute.Row row : disclosed.rows()) {
      names.addAll(row.names());
    }
    for (String name : decoded.names()) {
      if (!names.contains(name)) {
        return blank("retention-claim-undisclosed");
      }
    }
    return ok();
  }

  private static Dispute.Report verifyDispute(JsonNode evidence, JsonNode caller, Map<String, Hybrid.Pair> named) {
    if (evidence == null) {
      evidence = JsonNodeFactory.instance.nullNode();
    }
    Pins roots = resolveRoots(caller.get("roots"), named);
    if (roots.error != null) {
      return Dispute.refused("hybrid-policy-invalid");
    }
    Pins policy = resolveFull(caller.get("policy"), named);
    if (policy.error != null) {
      return Dispute.refused("hybrid-policy-invalid");
    }
    if (obj(evidence)) {
      for (String key : new String[] {"pins", "roots", "policy", "recipientPolicy"}) {
        if (evidence.has(key)) {
          return Dispute.refused("dispute-trust-not-input");
        }
      }
    }
    List<String> held = strings(caller.get("heldReceiptHashes"));
    if (!obj(evidence) || !obj(evidence.get("opening")) || !obj(evidence.get("disclosure")) || held == null) {
      return Dispute.refused("dispute-shape");
    }
    Chain chain = verifyDisclosureHybrid(evidence.get("disclosure"), evidence.get("opening"), policy.pins, roots.groups, roots.arbiter, held);
    if (!chain.code.isEmpty()) {
      return Dispute.refused(chain.code);
    }
    if (!evidence.has("retention") || evidence.get("retention") == null || evidence.get("retention").isNull()) {
      return new Dispute.Report(true, "conditional", "", List.of(), List.of("recipient-retention-unstated"));
    }
    if (!caller.has("recipientPolicy") || caller.get("recipientPolicy") == null || caller.get("recipientPolicy").isNull()) {
      return Dispute.refused("retention-signature");
    }
    Pins recipient = resolveFull(caller.get("recipientPolicy"), named);
    if (recipient.error != null || !obj(evidence.get("retention"))) {
      return Dispute.refused(recipient.error != null ? "retention-signature" : "dispute-shape");
    }
    Stated stated = statedHybrid(evidence.get("retention"), evidence.get("disclosure"), recipient.pins, chain.disclosed);
    if (!stated.ok && "issuer-key-mismatch".equals(stated.code)) {
      return Dispute.refused("retention-signature");
    }
    return retentionReport(chain.opened, stated);
  }

  private record Chain(Dispute.DisclosureClaims disclosed, Dispute.OpeningClaims opened, String code) {}

  private static Chain verifyDisclosureHybrid(
      JsonNode record, JsonNode opening, List<FullPin> policy, List<List<FullPin>> groups, List<String> arbiter, List<String> held) {
    Envelope verdict = verifyEnvelope(record, policy, DISCLOSURE, HybridRecords::disclosureClaims);
    if (!verdict.result.ok()) {
      return new Chain(null, null, verdict.result.code());
    }
    String coseHex = disclosureCose(record);
    if (coseHex == null) {
      return new Chain(null, null, "dispute-shape");
    }
    Read read = readCose(coseHex, DISCLOSURE);
    if (!read.code.isEmpty()) {
      return new Chain(null, null, read.code);
    }
    Dispute.DisclosureClaims signed;
    try {
      signed = Dispute.disclosurePayload(read.msg.payload(), false);
    } catch (Refusal e) {
      return new Chain(null, null, e.getMessage());
    }
    Hybrid.Result prepared = prepareClassic(opening);
    if (!prepared.ok()) {
      return new Chain(null, null, prepared.code());
    }
    Envelope openVerdict = underRoots(opening, groups, OPENING);
    if (!openVerdict.result.ok()) {
      return new Chain(null, null, openVerdict.result.code());
    }
    Finished finished = finishOpening(opening, openVerdict.pin, held);
    if (!finished.result.ok()) {
      return new Chain(null, null, finished.result.code());
    }
    String openingHash = HexFormat.of().formatHex(Cose.digest("SHA-256", finished.raw));
    if (!Dispute.sameHash(signed.openingHash(), openingHash)) {
      return new Chain(null, null, "opening-unverified");
    }
    String refusal = bind(signed, finished.body, Dispute.allowed(finished.body, arbiter), held);
    if (!refusal.isEmpty()) {
      return new Chain(null, null, refusal);
    }
    return new Chain(signed, finished.body, "");
  }

  private static Hybrid.Result disclosureClaims(byte[] payload, JsonNode nested) {
    if (!"cose".equals(text(nested.get("encoding")))) {
      return fail("pq-suite-mismatch", "encoding");
    }
    if (!obj(nested.get("claims"))) {
      return fail("pq-suite-mismatch", "claims");
    }
    try {
      Dispute.DisclosureClaims signed = Dispute.disclosurePayload(payload, true);
      Dispute.DisclosureClaims got = Dispute.normalizeDisclosure(nested.get("claims"), true, true);
      if (!got.equals(signed)) {
        return fail("pq-suite-mismatch", "claims");
      }
    } catch (Refusal e) {
      return fail("pq-suite-mismatch", "claims");
    }
    return null;
  }

  private static String bind(Dispute.DisclosureClaims signed, Dispute.OpeningClaims opened, Set<String> allowed, List<String> held) {
    if (!signed.id().equals(opened.id())) {
      return "dispute-id-mismatch";
    }
    if (!allowed.contains(signed.recipient())) {
      return "recipient-not-party";
    }
    Map<String, List<String>> requested = new HashMap<>();
    for (Dispute.Row row : opened.rows()) {
      requested.put(row.hash(), row.names());
    }
    Set<String> openHashes = new HashSet<>(opened.hashes());
    Set<String> heldSet = new HashSet<>(held);
    for (Dispute.Row row : signed.rows()) {
      if (!openHashes.contains(row.hash()) || !heldSet.contains(row.hash())) {
        return "receipt-unheld";
      }
      for (String name : row.names()) {
        String refusal = Dispute.claimRefusal(name, requested.get(row.hash()), opened.checks());
        if (refusal != null) {
          return refusal;
        }
      }
    }
    return "";
  }

  private static Stated statedHybrid(JsonNode statement, JsonNode disclosure, List<FullPin> pins, Dispute.DisclosureClaims disclosed) {
    Hybrid.Result prepared = prepareClassic(statement);
    if (!prepared.ok()) {
      return new Stated(false, prepared.code(), null);
    }
    Envelope verdict = verifyEnvelope(statement, pins, RETENTION, null);
    if (!verdict.result.ok()) {
      return new Stated(false, verdict.result.code(), null);
    }
    String coseHex = disclosureCose(disclosure);
    if (coseHex == null) {
      return new Stated(false, "dispute-shape", null);
    }
    Disclosed decodedDisclosure = readDisclosure(coseHex);
    if (!decodedDisclosure.code.isEmpty()) {
      return new Stated(false, decodedDisclosure.code, null);
    }
    if (!decodedDisclosure.body.equals(disclosed)) {
      return new Stated(false, "dispute-shape", null);
    }
    Hybrid.Result result = retentionAgainst(statement, verdict.pin, disclosed, decodedDisclosure.digest);
    Dispute.RetentionClaims body = null;
    if (obj(statement.get("receipt"))) {
      String cose = text(statement.get("receipt").get("coseHex"));
      if (cose != null) {
        Read read = readCose(cose, RETENTION);
        if (read.code.isEmpty()) {
          try {
            body = Dispute.retentionPayload(read.msg.payload());
          } catch (Refusal ignored) {
            body = null;
          }
        }
      }
    }
    if (result.ok()) {
      return new Stated(true, "", body);
    }
    if (BOUND.contains(result.code())) {
      return new Stated(false, result.code(), body);
    }
    return new Stated(false, result.code(), null);
  }

  private static Dispute.Report retentionReport(Dispute.OpeningClaims opened, Stated stated) {
    if (!stated.ok && (!BOUND.contains(stated.code) || stated.body == null)) {
      return Dispute.refused(stated.code);
    }
    if (stated.body == null) {
      return Dispute.refused("dispute-shape");
    }
    Set<String> readable = new HashSet<>(Dispute.readable(opened.checks()));
    List<String> findings = new ArrayList<>();
    for (String name : stated.body.names()) {
      if (!readable.contains(name)) {
        findings.add("recipient-claims-exceed-check");
      }
    }
    if (!findings.isEmpty()) {
      return new Dispute.Report(false, "unconditional", "", findings, List.of());
    }
    if (!stated.ok) {
      return Dispute.refused(stated.code);
    }
    Set<String> openChecks = new HashSet<>(opened.checks());
    for (String check : stated.body.checks()) {
      if (!openChecks.contains(check)) {
        return Dispute.refused("retention-check-not-opened");
      }
    }
    return new Dispute.Report(true, "unconditional", "", List.of(), List.of());
  }

  private record Kind(String name, byte[] issued) {}

  private record OpenSign(Cose.Sign1 msg, Cbor.CborMap unprot) {}

  private static OpenSign parseOpen(byte[] octets) throws Refusal {
    Object outer = Cbor.decode(octets);
    if (!(outer instanceof List<?> arr) || arr.size() != 4) {
      throw new Refusal("cose-sign1-length");
    }
    byte[] protectedBytes = bytes(arr.get(0));
    byte[] payload = bytes(arr.get(2));
    byte[] sig = bytes(arr.get(3));
    if (protectedBytes == null || !(arr.get(1) instanceof Cbor.CborMap unprot) || payload == null || sig == null) {
      throw new Refusal("cose-sign1-types");
    }
    Object header = Cbor.decode(protectedBytes);
    if (!(header instanceof Cbor.CborMap map)) {
      throw new Refusal("cose-protected-header");
    }
    return new OpenSign(new Cose.Sign1(protectedBytes, map, payload, sig), unprot);
  }

  private static byte[] reissued(byte[] protectedBytes, byte[] payload, byte[] sig) {
    byte[] p = Cbor.encode(new Cbor.Bytes(protectedBytes));
    byte[] body = Cbor.encode(new Cbor.Bytes(payload));
    byte[] s = Cbor.encode(new Cbor.Bytes(sig));
    if (p == null || body == null || s == null) {
      return null;
    }
    byte[] out = new byte[2 + p.length + body.length + s.length];
    out[0] = (byte) 0x84;
    System.arraycopy(p, 0, out, 1, p.length);
    out[1 + p.length] = (byte) 0xa0;
    System.arraycopy(body, 0, out, 2 + p.length, body.length);
    System.arraycopy(s, 0, out, 2 + p.length + body.length, s.length);
    return out;
  }

  private static Kind classify(byte[] octets) {
    OpenSign open;
    try {
      open = parseOpen(octets);
    } catch (Refusal e) {
      return new Kind("other", null);
    }
    Object typ = open.msg.header().get(16L);
    Object cty = open.msg.header().get(3L);
    if (Long.valueOf(KBT_TYP).equals(typ) && KBT.equals(cty)) {
      Object kcwt = open.msg.header().get(13L);
      if (!(kcwt instanceof List<?> arr) || arr.size() != 4) {
        return new Kind("other", null);
      }
      byte[] b0 = bytes(arr.get(0));
      byte[] b2 = bytes(arr.get(2));
      byte[] b3 = bytes(arr.get(3));
      if (b0 == null || b2 == null || b3 == null) {
        return new Kind("other", null);
      }
      return new Kind("presentation", reissued(b0, b2, b3));
    }
    if (Long.valueOf(SD_CWT).equals(typ) || BLINDED.equals(cty)) {
      if (open.unprot.pairs().isEmpty()) {
        return new Kind("issued", octets);
      }
      return new Kind("issued", reissued(open.msg.protectedBytes(), open.msg.payload(), open.msg.signature()));
    }
    return new Kind("other", null);
  }

  private static Hybrid.Result verifyHolder(JsonNode evidence, List<FullPin> pins, String aud) {
    if (!obj(evidence.get("receipt"))) {
      return fail("pq-suite-mismatch", "presented-object");
    }
    JsonNode receipt = evidence.get("receipt");
    JsonNode holderValue = receipt.get("holderPqCoseHex");
    boolean holderPresent = receipt.has("holderPqCoseHex") && holderValue != null && !holderValue.isNull() && !emptyText(holderValue);
    if (holderPresent) {
      if (!holderValue.isTextual()) {
        return fail("pq-signature-bad", "pq-hex-type");
      }
      if (holderValue.textValue().length() > HEX_MAX) {
        return fail("pq-signature-bad", "pq-hex-too-long");
      }
    }
    Envelope verdict = verifyEnvelope(evidence, pins, BLINDED, HybridRecords::blindedClaims);
    if (!verdict.result.ok()) {
      return verdict.result;
    }
    String coseHex = text(receipt.get("coseHex"));
    if (coseHex == null) {
      return fail("pq-suite-mismatch", "classic-hex");
    }
    Hex raw = takeHex(coseHex, "classic-hex-too-long");
    if (!raw.detail.isEmpty()) {
      return fail("pq-suite-mismatch", "classic-hex");
    }
    if (!"presentation".equals(classify(raw.bytes).name)) {
      return fail("pq-suite-mismatch", "missing-kbt");
    }
    if (aud.isEmpty()) {
      return fail("pq-suite-mismatch", "kbt-aud");
    }
    Presented presented = verifyPresentation(raw.bytes, aud, pins);
    if (!presented.code.isEmpty()) {
      return fail("pq-suite-mismatch", presented.code);
    }
    if (!presented.payload.has(-71101L)) {
      return fail("pq-signature-missing", "legacy-object");
    }
    byte[] rawKey = holderRaw(presented.payload.get(-71101L));
    if (rawKey == null) {
      return fail("pq-suite-mismatch", "holder-key");
    }
    return verifyHolderHalf(raw.bytes, holderPresent ? holderValue : null, rawKey);
  }

  private static Hybrid.Result blindedClaims(byte[] payload, JsonNode nested) {
    Object decoded;
    try {
      decoded = Cbor.decodeLoose(payload);
    } catch (Refusal e) {
      return fail("pq-suite-mismatch", "payload");
    }
    if (!(decoded instanceof Cbor.CborMap m)) {
      return fail("pq-suite-mismatch", "payload");
    }
    if (!m.has(8L) || !(m.get(8L) instanceof Cbor.CborMap)) {
      return fail("pq-suite-mismatch", "cnf");
    }
    if (!(m.get(1L) instanceof String) || !(m.get(2L) instanceof String)) {
      return fail("pq-suite-mismatch", "iss");
    }
    return null;
  }

  private static byte[] holderRaw(Object value) {
    if (!(value instanceof Cbor.CborMap m) || m.pairs().size() != 1) {
      return null;
    }
    if (!(m.get(1L) instanceof Cbor.CborMap key) || key.pairs().size() != 3) {
      return null;
    }
    if (!Long.valueOf(7L).equals(key.get(1L)) || !Long.valueOf(-50L).equals(key.get(3L))) {
      return null;
    }
    byte[] raw = bytes(key.get(-1L));
    if (raw == null || raw.length != 2592) {
      return null;
    }
    try {
      new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, raw);
    } catch (RuntimeException e) {
      return null;
    }
    return raw;
  }

  private static Hybrid.Result verifyHolderHalf(byte[] kbt, JsonNode hexValue, byte[] rawKey) {
    if (hexValue == null || hexValue.isNull() || emptyText(hexValue)) {
      return fail("pq-signature-missing", "pq-absent");
    }
    if (!hexValue.isTextual()) {
      return fail("pq-signature-bad", "pq-hex-type");
    }
    if (hexValue.textValue().length() > HEX_MAX) {
      return fail("pq-signature-bad", "pq-hex-too-long");
    }
    OpenSign classic;
    try {
      classic = parseOpen(kbt);
    } catch (Exception e) {
      return fail("pq-suite-mismatch", coseDetail(e));
    }
    Hex pqRaw = takeHex(hexValue.textValue(), "pq-hex-too-long");
    if (!pqRaw.detail.isEmpty()) {
      return fail("pq-signature-bad", pqRaw.detail);
    }
    Cose.Sign1 pq;
    try {
      pq = Cose.parseSign1(pqRaw.bytes);
    } catch (Exception e) {
      return fail("pq-signature-bad", coseDetail(e));
    }
    String problem = profileProblem(classic.msg.header(), pq.header(), classic.msg.payload(), pq.payload(), kbt, KBT, true);
    if (!problem.isEmpty()) {
      return fail("pq-suite-mismatch", problem);
    }
    byte[] kid = bytes(pq.header().get(4L));
    byte[] der = new byte[PublicValue.MLDSA87_PREFIX.length + rawKey.length];
    System.arraycopy(PublicValue.MLDSA87_PREFIX, 0, der, 0, PublicValue.MLDSA87_PREFIX.length);
    System.arraycopy(rawKey, 0, der, PublicValue.MLDSA87_PREFIX.length, rawKey.length);
    if (kid == null || !Arrays.equals(kid, Cose.kidOf(der))) {
      return fail("issuer-key-mismatch", "kid");
    }
    if (pq.signature().length != PQ_SIG) {
      return fail("pq-signature-bad", "pq-signature-length");
    }
    if (!pqVerify(der, Cose.sigStructure(pq.protectedBytes(), pq.payload()), pq.signature())) {
      return fail("pq-signature-bad", "pq-verify");
    }
    return ok();
  }

  /**
   * The issuer check both sealed plaintext forms call, with the pinned issuer pair. A profile fault
   * is {@code pq-suite-mismatch}. {@link #findFull} and {@link #verifyHalves} keep their codes.
   */
  static String verifyIssuedHalves(byte[] issued, Cose.Sign1 pq, byte[] ed, byte[] pqDer) {
    Cose.Sign1 issuedMsg;
    try {
      issuedMsg = Cose.parseSign1(issued);
    } catch (Refusal e) {
      return "disclosure-encoding";
    }
    if (!profileProblem(issuedMsg.header(), pq.header(), issuedMsg.payload(), pq.payload(), issued, BLINDED, false).isEmpty()) {
      return "pq-suite-mismatch";
    }
    FullPin pin = new FullPin(ed, pqDer, "");
    Found chosen = findFull(issuedMsg.header(), pq.header(), List.of(pin));
    if (chosen.error != null) {
      return chosen.error.code();
    }
    Hybrid.Result verdict = verifyHalves(issuedMsg, pq, pin);
    return verdict.ok() ? "" : verdict.code();
  }

  /** Whether the issued payload names claim -71101. An unreadable payload does not. */
  static boolean issuedNamesHolderKey(byte[] issued) {
    Cose.Sign1 msg;
    try {
      msg = Cose.parseSign1(issued);
    } catch (Refusal e) {
      return false;
    }
    Object decoded;
    try {
      decoded = Cbor.decodeLoose(msg.payload());
    } catch (Refusal e) {
      return false;
    }
    return decoded instanceof Cbor.CborMap claims && claims.has(-71101L);
  }

  /**
   * The ML-DSA-87 raw key claim -71101 names. A missing claim is {@code pq-signature-missing}, an
   * unreadable payload is {@code disclosure-encoding}, and a bad confirmation is {@code
   * pq-suite-mismatch}.
   */
  static byte[] holderKeyFromIssued(byte[] issued) throws Refusal {
    Cose.Sign1 msg;
    try {
      msg = Cose.parseSign1(issued);
    } catch (Refusal e) {
      throw new Refusal("disclosure-encoding");
    }
    Object decoded;
    try {
      decoded = Cbor.decodeLoose(msg.payload());
    } catch (Refusal e) {
      throw new Refusal("disclosure-encoding");
    }
    if (!(decoded instanceof Cbor.CborMap claims)) {
      throw new Refusal("disclosure-encoding");
    }
    if (!claims.has(-71101L)) {
      throw new Refusal("pq-signature-missing");
    }
    byte[] raw = holderRaw(claims.get(-71101L));
    if (raw == null) {
      throw new Refusal("pq-suite-mismatch");
    }
    return raw;
  }

  /** The holder half under the raw ML-DSA-87 key, as {@link #verifyHolderHalf} checks it. */
  static String checkHolderHalf(byte[] presentation, byte[] holder, byte[] rawKey) {
    JsonNode hex = JsonNodeFactory.instance.textNode(HexFormat.of().formatHex(holder));
    Hybrid.Result verdict = verifyHolderHalf(presentation, hex, rawKey);
    return verdict.ok() ? "" : verdict.code();
  }

  static boolean edSignatureOk(byte[] der, byte[] protectedBytes, byte[] payload, byte[] signature) {
    return edVerify(der, Cose.sigStructure(protectedBytes, payload), signature);
  }

  static boolean pqSignatureOk(byte[] der, byte[] protectedBytes, byte[] payload, byte[] signature) {
    return pqVerify(der, Cose.sigStructure(protectedBytes, payload), signature);
  }

  /** {@link #profileProblem} for an issued SD-CWT and a PQ half that is itself a COSE_Sign1. */
  static String blindedProfileDetail(byte[] issued, byte[] pqHalf) throws Refusal {
    Cose.Sign1 issuedMsg = Cose.parseSign1(issued);
    Cose.Sign1 pq = Cose.parseSign1(pqHalf);
    return profileProblem(issuedMsg.header(), pq.header(), issuedMsg.payload(), pq.payload(), issued, BLINDED, false);
  }

  /** {@link #profileProblem} when the PQ half's protected header is not yet a COSE_Sign1. */
  static String blindedHeaderProblem(byte[] issued, byte[] pqProtected, byte[] pqPayload) throws Refusal {
    Cose.Sign1 issuedMsg = Cose.parseSign1(issued);
    if (!(Cbor.decode(pqProtected) instanceof Cbor.CborMap header)) {
      throw new Refusal("cose-protected-header");
    }
    return profileProblem(issuedMsg.header(), header, issuedMsg.payload(), pqPayload, issued, BLINDED, false);
  }

  private static Presented verifyPresentation(byte[] presentation, String aud, List<FullPin> pins) {
    if (!"presentation".equals(classify(presentation).name)) {
      return new Presented(null, "missing-kbt");
    }
    OpenSign outer;
    try {
      outer = parseOpen(presentation);
    } catch (Refusal e) {
      return new Presented(null, "missing-kbt");
    }
    Object kcwt = outer.msg.header().get(13L);
    if (!(kcwt instanceof List<?> arr) || arr.size() != 4) {
      return new Presented(null, "missing-kbt");
    }
    byte[] protectedBytes = bytes(arr.get(0));
    byte[] payloadBytes = bytes(arr.get(2));
    byte[] sig = bytes(arr.get(3));
    if (protectedBytes == null || !(arr.get(1) instanceof Cbor.CborMap) || payloadBytes == null || sig == null) {
      return new Presented(null, "missing-kbt");
    }
    byte[] issued = reissued(protectedBytes, payloadBytes, sig);
    FullPin pin = null;
    for (FullPin candidate : pins) {
      if (coseEd(issued, candidate.ed, BLINDED)) {
        pin = candidate;
        break;
      }
    }
    if (pin == null) {
      return new Presented(null, "issuer-signature");
    }
    Object decodedPayload;
    Object decodedInner;
    try {
      decodedPayload = Cbor.decodeLoose(payloadBytes);
      decodedInner = Cbor.decode(protectedBytes);
    } catch (Refusal e) {
      return new Presented(null, "issuer-signature");
    }
    if (!(decodedPayload instanceof Cbor.CborMap payload) || !(decodedInner instanceof Cbor.CborMap inner)) {
      return new Presented(null, "issuer-signature");
    }
    if (!longEq(inner, 16L, SD_CWT) || !longEq(inner, 170L, SD_ALG) || !BLINDED.equals(inner.get(3L))) {
      return new Presented(null, "issuer-signature");
    }
    if (!(payload.get(2L) instanceof String) || !issuerBound(payload, pin.ed)) {
      return new Presented(null, "issuer-signature");
    }
    if (!audienceAdmits(payload.get(3L), payload.has(3L), aud)) {
      return new Presented(null, "kbt-aud");
    }
    Object kbtDecoded;
    try {
      kbtDecoded = Cbor.decodeLoose(outer.msg.payload());
    } catch (Refusal e) {
      return new Presented(null, "kbt-claims");
    }
    if (!(kbtDecoded instanceof Cbor.CborMap kbt)) {
      return new Presented(null, "kbt-claims");
    }
    if (kbt.has(1L) || kbt.has(2L)) {
      return new Presented(null, "kbt-claims");
    }
    if (!aud.equals(kbt.get(3L))) {
      return new Presented(null, "kbt-aud");
    }
    boolean hasIat = kbt.has(6L);
    boolean hasCti = kbt.has(7L);
    if (hasIat == hasCti) {
      return new Presented(null, "kbt-time");
    }
    if (hasIat && !uintClaim(kbt.get(6L))) {
      return new Presented(null, "kbt-time");
    }
    if (hasCti && bytes(kbt.get(7L)) == null) {
      return new Presented(null, "kbt-time");
    }
    byte[] holderDer = boundHolder(payload);
    if (holderDer == null || !coseEdOpen(presentation, holderDer, KBT)) {
      return new Presented(null, "kbt-cnf");
    }
    Object digests = payload.get(new Cbor.Simple(59));
    if (!payload.has(new Cbor.Simple(59)) || !(digests instanceof List<?> list)) {
      return new Presented(null, "issuer-signature");
    }
    for (Object item : list) {
      byte[] b = bytes(item);
      if (b == null || b.length != 32) {
        return new Presented(null, "issuer-signature");
      }
    }
    Map<Long, Object> revealed = new HashMap<>();
    Cbor.CborMap unprot = (Cbor.CborMap) arr.get(1);
    if (unprot.has(17L)) {
      if (!(unprot.get(17L) instanceof List<?> items) || items.isEmpty()) {
        return new Presented(null, "sd-claims-empty");
      }
      Set<String> seenDigest = new HashSet<>();
      Set<Long> seenKey = new HashSet<>();
      for (Object item : items) {
        byte[] innerBytes = bytes(item);
        if (innerBytes == null) {
          return new Presented(null, "disclosure-digest-mismatch");
        }
        byte[] encoded = Cbor.encode(new Cbor.Bytes(innerBytes));
        if (encoded == null) {
          return new Presented(null, "disclosure-digest-mismatch");
        }
        byte[] sum = Cose.digest("SHA-256", encoded);
        String key = HexFormat.of().formatHex(sum);
        if (!seenDigest.add(key)) {
          return new Presented(null, "duplicate-disclosure");
        }
        Object decodedItem;
        try {
          decodedItem = Cbor.decodeLoose(innerBytes);
        } catch (Refusal e) {
          return new Presented(null, "disclosure-digest-mismatch");
        }
        if (!(decodedItem instanceof List<?> parts) || parts.isEmpty()) {
          return new Presented(null, "disclosure-digest-mismatch");
        }
        byte[] salt = bytes(parts.get(0));
        if (salt == null || salt.length != 16) {
          return new Presented(null, "disclosure-digest-mismatch");
        }
        if (parts.size() == 1) {
          if (!digestListed(list, sum)) {
            return new Presented(null, "disclosure-digest-mismatch");
          }
          continue;
        }
        if (parts.size() != 3 || !(parts.get(2) instanceof Long label) || !redactable(label)) {
          return new Presented(null, "disclosure-digest-mismatch");
        }
        if (payload.has(label)) {
          return new Presented(null, "disclosure-structural");
        }
        if (!seenKey.add(label)) {
          return new Presented(null, "duplicate-disclosure");
        }
        if (!digestListed(list, sum)) {
          return new Presented(null, "disclosure-digest-mismatch");
        }
        revealed.put(label, parts.get(1));
      }
    }
    TextField policy = cborTextOrNull(payload, -70005L);
    TextField manifest = cborTextOrNull(payload, -70006L);
    TextField nonce = cborTextOrNull(payload, -70010L);
    TextField prev = cborTextOrNull(payload, -70011L);
    TextField outcome = cborTextOrNull(payload, -70012L);
    if (!policy.ok || !manifest.ok || !nonce.ok || !prev.ok || !outcome.ok || !(payload.get(-70007L) instanceof Boolean flag) || !uintClaim(payload.get(-70009L))) {
      return new Presented(null, "issuer-signature");
    }
    String policyText = policy.text == null ? "" : policy.text;
    String nonceText = nonce.text == null ? "" : nonce.text;
    String outcomeText = outcome.text == null ? "" : outcome.text;
    if (policyText.isEmpty() || nonceText.isEmpty() || (!outcomeText.equals("settled") && !outcomeText.equals("aborted"))) {
      return new Presented(null, "issuer-signature");
    }
    String amount = null;
    boolean x402Nil = false;
    boolean x402Set = false;
    for (long label : new long[] {-70001L, -70002L, -70003L, -70004L, -70008L}) {
      boolean disclosed = revealed.containsKey(label);
      Object value = disclosed ? revealed.get(label) : payload.get(label);
      if (!disclosed && !payload.has(label)) {
        continue;
      }
      if (label == -70008L) {
        if (value != Cbor.Null.INSTANCE) {
          if (!(value instanceof String)) {
            return new Presented(null, "disclosure-digest-mismatch");
          }
        } else {
          x402Nil = true;
        }
        x402Set = true;
        continue;
      }
      if (!(value instanceof String text)) {
        return new Presented(null, "disclosure-digest-mismatch");
      }
      if (label == -70003L) {
        amount = text;
      }
    }
    if (nonceText.getBytes(StandardCharsets.UTF_8).length < 16) {
      return new Presented(null, "issuer-signature");
    }
    if (flag != (manifest.text == null)) {
      return new Presented(null, "issuer-signature");
    }
    if (!HASH.matcher(policyText).matches()) {
      return new Presented(null, "issuer-signature");
    }
    if (manifest.text != null && !HASH.matcher(manifest.text).matches()) {
      return new Presented(null, "issuer-signature");
    }
    if (prev.text != null && !HASH.matcher(prev.text).matches()) {
      return new Presented(null, "issuer-signature");
    }
    if (amount != null && !AMOUNT.matcher(amount).matches()) {
      return new Presented(null, "issuer-signature");
    }
    if (outcomeText.equals("settled") && x402Set && x402Nil) {
      return new Presented(null, "issuer-signature");
    }
    return new Presented(payload, "");
  }

  private static TextField cborTextOrNull(Cbor.CborMap map, long label) {
    if (!map.has(label)) {
      return new TextField(false, null);
    }
    Object value = map.get(label);
    if (value == Cbor.Null.INSTANCE) {
      return new TextField(true, null);
    }
    if (value instanceof String s) {
      return new TextField(true, s);
    }
    return new TextField(false, null);
  }

  private static boolean issuerBound(Cbor.CborMap payload, byte[] der) {
    return identity("cedulon:issuer:", der).equals(payload.get(1L));
  }

  private static byte[] boundHolder(Cbor.CborMap payload) {
    if (!(payload.get(2L) instanceof String sub) || !(payload.get(8L) instanceof Cbor.CborMap cnf)) {
      return null;
    }
    byte[] der = coseKeyDer(cnf.get(1L));
    if (der == null || !identity("cedulon:holder:", der).equals(sub)) {
      return null;
    }
    return der;
  }

  private static byte[] coseKeyDer(Object key) {
    if (!(key instanceof Cbor.CborMap m) || !Long.valueOf(1L).equals(m.get(1L)) || !Long.valueOf(6L).equals(m.get(-1L))) {
      return null;
    }
    byte[] raw = bytes(m.get(-2L));
    if (raw == null || raw.length != 32) {
      return null;
    }
    byte[] der = new byte[PublicValue.ED25519_PREFIX.length + raw.length];
    System.arraycopy(PublicValue.ED25519_PREFIX, 0, der, 0, PublicValue.ED25519_PREFIX.length);
    System.arraycopy(raw, 0, der, PublicValue.ED25519_PREFIX.length, raw.length);
    return PublicValue.canonicalSpki(der, false) ? der : null;
  }

  private static boolean coseEd(byte[] octets, byte[] der, String contentType) {
    try {
      Cose.Sign1 msg = Cose.parseSign1(octets);
      return contentType.equals(msg.header().get(3L))
          && longEq(msg.header(), 1L, -19L)
          && edVerify(der, Cose.sigStructure(msg.protectedBytes(), msg.payload()), msg.signature());
    } catch (Exception e) {
      return false;
    }
  }

  private static boolean coseEdOpen(byte[] octets, byte[] der, String contentType) {
    try {
      OpenSign msg = parseOpen(octets);
      return contentType.equals(msg.msg.header().get(3L))
          && longEq(msg.msg.header(), 1L, -19L)
          && edVerify(der, Cose.sigStructure(msg.msg.protectedBytes(), msg.msg.payload()), msg.msg.signature());
    } catch (Exception e) {
      return false;
    }
  }

  private static boolean audienceAdmits(Object value, boolean present, String expected) {
    if (!present) {
      return true;
    }
    if (value instanceof String s) {
      return s.equals(expected);
    }
    if (!(value instanceof List<?> list)) {
      return false;
    }
    boolean found = false;
    for (Object item : list) {
      if (!(item instanceof String s)) {
        return false;
      }
      if (s.equals(expected)) {
        found = true;
      }
    }
    return found;
  }

  private static boolean digestListed(List<?> list, byte[] hash) {
    for (Object item : list) {
      byte[] got = bytes(item);
      if (got != null && Arrays.equals(got, hash)) {
        return true;
      }
    }
    return false;
  }

  private static boolean redactable(long label) {
    return label == -70001L || label == -70002L || label == -70003L || label == -70004L || label == -70008L;
  }

  private static boolean uintClaim(Object value) {
    return value instanceof Long n && n >= 0 && n <= Cbor.MAX_SAFE;
  }

  private static String identity(String prefix, byte[] der) {
    return prefix + HexFormat.of().formatHex(Cose.digest("SHA-256", der));
  }

  private static boolean longEq(Cbor.CborMap header, long key, long want) {
    return Long.valueOf(want).equals(header.get(key));
  }

  private static byte[] bytes(Object value) {
    return value instanceof Cbor.Bytes b ? b.value() : null;
  }

  private static boolean obj(JsonNode node) {
    return node != null && node.isObject();
  }

  private static String text(JsonNode node) {
    return node != null && node.isTextual() ? node.textValue() : null;
  }

  private static boolean emptyText(JsonNode node) {
    return node != null && node.isTextual() && node.textValue().isEmpty();
  }

  private static List<String> strings(JsonNode value) {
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
}
