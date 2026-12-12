package io.github.dogrucanemek_alt.cedulon;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

/** Hybrid (Ed25519 + ML-DSA-87) receipt evidence, as draft-dogru-cedulon-pq-hybrid-01 profiles it. */
public final class Hybrid {
  private Hybrid() {}

  private static final String PAIR_LABEL = "cedulon-pair";
  private static final int HEX_MAX = 131072;
  private static final int MLDSA87_SIGNATURE_SIZE = 4627;

  /**
   * One configured key pair of a role, as public values.
   *
   * @param ed25519Spki the Ed25519 public key, as a PUBLIC KEY PEM
   * @param mlDsa87Spki the ML-DSA-87 public key, as a PUBLIC KEY PEM
   */
  public record Pair(String ed25519Spki, String mlDsa87Spki) {}

  /**
   * The evidence verdict; a refusal carries a code and a detail naming it.
   *
   * @param ok whether the evidence verifies
   * @param code the refusal code, or empty when the evidence verifies
   * @param detail the refusal's detail name, or empty when the evidence verifies
   */
  public record Result(boolean ok, String code, String detail) {}

  private static Result fail(String code, String detail) {
    return new Result(false, code, detail);
  }

  private static Object[] mldsaKey(String text) {
    byte[] der = PublicValue.spkiDer(text);
    if (!PublicValue.canonicalSpki(der, true)) {
      return null;
    }
    byte[] raw = Arrays.copyOfRange(der, PublicValue.MLDSA87_PREFIX.length, der.length);
    try {
      return new Object[] {new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, raw), der};
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  /** Whether every protected label is one of the allowed integers or texts. */
  public static boolean labelsWithin(Cbor.CborMap h, Set<Long> ints, Set<String> texts) {
    for (Cbor.Pair p : h.pairs()) {
      if (p.key() instanceof Long i ? !ints.contains(i) : !(p.key() instanceof String t) || !texts.contains(t)) {
        return false;
      }
    }
    return true;
  }

  /**
   * Verifies hybrid receipt evidence (a JSON object) against the configured receipt pairs.
   *
   * @param ev the evidence, parsed with {@link Verifier#jsonMapper()}
   * @param pairs the configured receipt key pairs
   * @return the verdict
   */
  public static Result verifyHybridReceipt(JsonNode ev, List<Pair> pairs) {
    if (ev == null || !ev.isObject()) {
      return fail("pq-suite-mismatch", "wrapper-members");
    }
    // 1. Wrapper shape.
    if (!ev.has("hybrid")) {
      for (String k : new String[] {"claims", "coseHex", "encoding", "signature", "publicKeyPem"}) {
        if (ev.has(k)) {
          return fail("pq-signature-missing", "legacy-object");
        }
      }
      return fail("pq-suite-mismatch", "wrapper-members");
    }
    if (!PublicValue.sameNumber(ev.get("hybrid"), 1)) {
      return fail("pq-suite-mismatch", "wrapper-version");
    }
    if (!ev.has("receipt") && ev.has("checkpoint")) {
      return fail("pq-suite-mismatch", "wrapper-role");
    }
    for (Iterator<String> it = ev.fieldNames(); it.hasNext(); ) {
      String k = it.next();
      if (!k.equals("hybrid") && !k.equals("receipt") && !k.equals("pqCoseHex")) {
        return fail("pq-suite-mismatch", "wrapper-members");
      }
    }
    JsonNode inner = ev.get("receipt");
    if (inner == null || !inner.isObject()) {
      return fail("pq-suite-mismatch", "wrapper-members");
    }
    JsonNode pq = ev.get("pqCoseHex");
    if (pq == null || (pq.isTextual() && pq.textValue().isEmpty())) {
      return fail("pq-signature-missing", "pq-absent");
    }
    if (!pq.isTextual()) {
      return fail("pq-signature-bad", "pq-hex-type");
    }
    // 2. PQ hex length.
    if (pq.textValue().length() > HEX_MAX) {
      return fail("pq-signature-bad", "pq-hex-too-long");
    }
    // 3. Classic hex and decode.
    JsonNode classicHex = inner.get("coseHex");
    if (classicHex == null || !classicHex.isTextual() || classicHex.textValue().isEmpty()) {
      return fail("pq-suite-mismatch", "classic-hex-absent");
    }
    if (classicHex.textValue().length() > HEX_MAX) {
      return fail("pq-suite-mismatch", "classic-hex-too-long");
    }
    byte[] classicBytes;
    Cose.Sign1 c;
    try {
      classicBytes = Cose.hexBytes(classicHex);
      c = Cose.parseSign1(classicBytes);
    } catch (Refusal r) {
      return fail("pq-suite-mismatch", r.getMessage());
    }
    // 4. PQ hex and decode.
    Cose.Sign1 q;
    try {
      q = Cose.parseSign1(Cose.hexBytes(pq));
    } catch (Refusal r) {
      return fail("pq-signature-bad", r.getMessage());
    }
    // 5. Profile.
    if (!labelsWithin(c.header(), Set.of(1L, 2L, 3L, 4L), Set.of())
        || !labelsWithin(q.header(), Set.of(1L, 2L, 3L, 4L), Set.of(PAIR_LABEL))) {
      return fail("pq-suite-mismatch", "labels");
    }
    if (!Cose.critOk(c.header()) || !Cose.critOk(q.header())) {
      return fail("pq-suite-mismatch", "crit");
    }
    if (!Long.valueOf(-19).equals(c.header().get(1L)) || !Long.valueOf(-50).equals(q.header().get(1L))) {
      return fail("pq-suite-mismatch", "alg");
    }
    if (!Cose.CTY_RECEIPT.equals(c.header().get(3L)) || !Cose.CTY_RECEIPT.equals(q.header().get(3L))) {
      return fail("pq-suite-mismatch", "content-type");
    }
    if (!(c.header().get(4L) instanceof Cbor.Bytes ck) || !(q.header().get(4L) instanceof Cbor.Bytes qk)) {
      return fail("pq-suite-mismatch", "kid");
    }
    if (!Arrays.equals(c.payload(), q.payload())) {
      return fail("pq-suite-mismatch", "payload");
    }
    byte[] want = Cbor.encode(List.of(1L, List.of(-19L, -50L),
        new Cbor.Bytes(Cose.digest("SHA-384", classicBytes))));
    byte[] got = q.header().has(PAIR_LABEL) ? Cbor.encode(q.header().get(PAIR_LABEL)) : null;
    if (got == null || !Arrays.equals(got, want)) {
      return fail("pq-suite-mismatch", "pair");
    }
    // 6. Presented claims.
    JsonNode encoding = inner.get("encoding");
    if (encoding == null || !encoding.isTextual() || !encoding.textValue().equals("cose")) {
      return fail("pq-suite-mismatch", "encoding");
    }
    JsonNode presentedClaims = inner.get("claims");
    if (presentedClaims == null || !presentedClaims.isObject()) {
      return fail("pq-suite-mismatch", "claims");
    }
    Map<String, Object> claims;
    try {
      claims = Claims.decodeReceiptClaims(c.payload());
    } catch (Refusal r) {
      return fail("pq-suite-mismatch", "claims");
    }
    if (!Claims.isHash(claims.get("policyHash"))) {
      return fail("pq-suite-mismatch", "claims");
    }
    for (String n : new String[] {"manifestHash", "prevReceiptHash"}) {
      if (claims.get(n) instanceof String && !Claims.isHash(claims.get(n))) {
        return fail("pq-suite-mismatch", "claims");
      }
    }
    if (!Claims.sameClaims(presentedClaims, claims)) {
      return fail("pq-suite-mismatch", "claims");
    }
    // 7. A configured pair holding both kids.
    Ed25519PublicKeyParameters edPub = null;
    MLDSAPublicKeyParameters pqPub = null;
    for (Pair p : pairs == null ? List.<Pair>of() : pairs) {
      if (p == null) {
        continue;
      }
      Object[] e = Cose.ed25519Key(p.ed25519Spki());
      Object[] m = mldsaKey(p.mlDsa87Spki());
      if (e == null || m == null) {
        continue;
      }
      if (Arrays.equals(Cose.kidOf((byte[]) e[1]), ck.value()) && Arrays.equals(Cose.kidOf((byte[]) m[1]), qk.value())) {
        edPub = (Ed25519PublicKeyParameters) e[0];
        pqPub = (MLDSAPublicKeyParameters) m[0];
        break;
      }
    }
    if (pqPub == null) {
      return fail("issuer-key-mismatch", "kid");
    }
    // 8. Lengths, PQ first.
    if (q.signature().length != MLDSA87_SIGNATURE_SIZE) {
      return fail("pq-signature-bad", "pq-signature-length");
    }
    if (c.signature().length != 64) {
      return fail("classic-signature-bad", "classic-signature-length");
    }
    // 9. Ed25519, then ML-DSA-87 with an empty context.
    if (!Cose.ed25519Ok(edPub, c)) {
      return fail("classic-signature-bad", "classic-verify");
    }
    boolean pqOk;
    try {
      MLDSASigner s = new MLDSASigner();
      s.init(false, pqPub);
      byte[] tbs = Cose.sigStructure(q.protectedBytes(), q.payload());
      s.update(tbs, 0, tbs.length);
      pqOk = s.verifySignature(q.signature());
    } catch (RuntimeException e) {
      pqOk = false;
    }
    if (!pqOk) {
      return fail("pq-signature-bad", "pq-verify");
    }
    return new Result(true, "", "");
  }
}
