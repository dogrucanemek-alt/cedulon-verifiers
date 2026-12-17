package io.github.dogrucanemek_alt.cedulon;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.hpke.HPKEContext;

/**
 * Sealed disclosure: each receipt a verified disclosure record lists, sealed to the recipient's KEM
 * key in a COSE_Encrypt0 that travels as the payload of a hybrid COSE_Sign1 of content type {@code
 * application/cedulon-sealed-disclosure}.
 *
 * <p>The COSE_Encrypt0 is the untagged array {@code [protected, {-4: ek}, ciphertext]} with the
 * protected header {@code {1: -65601, 4: kid, -71001: kemStatementHash, -71002: receiptHash}}. HPKE
 * runs in Base mode with MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM and an empty {@code info}; its
 * {@code aad} is the Enc_structure {@code ["Encrypt0", protected, recordHash]}. The plaintext is the
 * map {@code {-71011: parts, -71012: pad}}. {@code parts} is {@code [presentation, pqHalf]} or the
 * compact triple {@code [presentation, detachedIssuerHalf, holderPqHalf]}, padded with zero octets
 * to a multiple of 1024.
 *
 * <p>Every envelope is verified, and every object parsed, before any value is compared. Then each
 * object is opened on an HPKE context of its own. The presentation must carry the receipt the object
 * names: SHA-256 of the issued SD-CWT in header 13 of its key binding token. Both plaintext forms
 * then run one issuer check: the issued header's profile and key lookup, the Ed25519 signature, and
 * the ML-DSA-87 half's header, pair binding and signature. The compact form restores the issuer
 * half's null payload from that issued SD-CWT and checks the holder half under the ML-DSA-87 key
 * claim -71101 names. The presentation's other signatures and claims are not checked.
 */
public final class Sealed {
  private Sealed() {}

  /** Content type of the hybrid COSE_Sign1 that carries one sealed COSE_Encrypt0. */
  public static final String CTY_SEALED_DISCLOSURE = "application/cedulon-sealed-disclosure";

  /** COSE {@code alg} of HPKE MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM, a private-use value. */
  public static final long COSE_ALG_HPKE_MLKEM1024_P384 = -65601L;

  /**
   * The outcome of opening. When {@code ok}, {@code receiptHashes} are the record's, in its order,
   * and {@code plaintexts} holds the padded plaintext sealed for each. When refused, {@code code}
   * names the first refusal and both lists are empty.
   */
  public record Opened(boolean ok, String code, List<String> receiptHashes, List<byte[]> plaintexts) {}

  private record Parsed(
      byte[] protectedBytes, byte[] kid, byte[] statementHash, String receiptHash, byte[] ek, byte[] ciphertext) {}

  private static final long HDR_ALG = 1L;
  private static final long HDR_KID = 4L;
  private static final long HDR_EK = -4L;
  private static final long HDR_KCWT = 13L;
  private static final long LABEL_KEM_STATEMENT_HASH = -71001L;
  private static final long LABEL_RECEIPT_HASH = -71002L;
  private static final long LABEL_PRESENTATION = -71011L;
  private static final long LABEL_PAD = -71012L;
  private static final Set<Long> PROTECTED_LABELS = Set.of(HDR_ALG, HDR_KID, LABEL_KEM_STATEMENT_HASH, LABEL_RECEIPT_HASH);
  private static final Set<String> WRAPPER = Set.of("hybrid", "receipt", "pqCoseHex");
  private static final Set<String> CLASSIC = Set.of("claims", "coseHex", "encoding", "signature", "publicKeyPem");
  private static final int HASH_LENGTH = 32;
  private static final int EK_LENGTH = 1665;
  private static final int PRIVATE_KEY_LENGTH = 32;
  private static final int TAG_LENGTH = 16;
  private static final int PAD_BLOCK = 1024;
  private static final int PLAINTEXT_MAX = 14336;
  private static final int OBJECTS_MAX = 256;
  private static final Pattern HASH = Pattern.compile("[0-9a-f]{64}");
  private static final HexFormat HEX = HexFormat.of();

  /** The one HPKE suite of a sealed disclosure, draft-ietf-hpke-pq-05 Appendix A.6, in Base mode. */
  static HPKE hpke() {
    return new HPKE(HPKE.mode_base, HPKE.kem_MLKEM1024_P384, HPKE.kdf_HKDF_SHA384, HPKE.aead_AES_GCM256);
  }

  /**
   * Opens the sealed objects of a verified disclosure record.
   *
   * @param record the record as {@link Dispute#verifyDisclosureWithPair} returned it
   * @param policy the hybrid policy the envelopes are verified under; each must be signed by the
   *     record's pair
   * @param kemStatementHash SHA-256 of the recipient's KEM key statement, lowercase hex
   * @param recipientPrivateKey the recipient's serialized MLKEM1024-P384 private key, 32 octets
   * @param sealed the presented objects, one per receipt the record lists
   */
  public static Opened open(
      Dispute.VerifiedRecord record, JsonNode policy, String kemStatementHash, byte[] recipientPrivateKey, JsonNode sealed) {
    try {
      return openAll(record, policy, kemStatementHash, recipientPrivateKey, sealed);
    } catch (Refusal refusal) {
      return new Opened(false, refusal.getMessage(), List.of(), List.of());
    }
  }

  private static Opened openAll(
      Dispute.VerifiedRecord record, JsonNode policy, String kemStatementHash, byte[] recipientPrivateKey, JsonNode sealed)
      throws Refusal {
    if (record == null || policy == null) {
      throw new Refusal("disclosure-encoding");
    }
    if (kemStatementHash == null || !HASH.matcher(kemStatementHash).matches()) {
      throw new Refusal("disclosure-statement-hash");
    }
    if (recipientPrivateKey == null) {
      throw new Refusal("disclosure-open-failed");
    }
    byte[] privateKey = recipientPrivateKey.clone();
    if (sealed == null || !sealed.isArray() || sealed.size() > OBJECTS_MAX) {
      throw new Refusal("disclosure-encoding");
    }
    if (sealed.isEmpty()) {
      throw new Refusal("disclosure-receipt-set");
    }
    List<byte[][]> pairs = Erasure.policy(policy);
    List<Parsed> objects = new ArrayList<>();
    for (int i = 0; i < sealed.size(); i++) {
      objects.add(parse(envelope(sealed.get(i), pairs, record)));
    }
    Map<String, Integer> named = new HashMap<>();
    for (Parsed object : objects) {
      named.merge(object.receiptHash, 1, Integer::sum);
    }
    byte[] recipient = record.recipient().getBytes(StandardCharsets.UTF_8);
    byte[] statementHash = HEX.parseHex(kemStatementHash);
    byte[] recordHash = HEX.parseHex(record.recordHash());
    Map<String, byte[]> opened = new HashMap<>();
    for (Parsed object : objects) {
      // In the order the opener compares them: kid, kemStatementHash, receiptHash.
      if (!Arrays.equals(object.kid, recipient)) {
        throw new Refusal("disclosure-kid");
      }
      if (!Arrays.equals(object.statementHash, statementHash)) {
        throw new Refusal("disclosure-statement-hash");
      }
      if (!record.receiptHashes().contains(object.receiptHash) || named.get(object.receiptHash) != 1) {
        throw new Refusal("disclosure-receipt-set");
      }
      byte[] plaintext = hpkeOpen(object, recordHash, privateKey);
      acceptOpened(plaintext, object.receiptHash, record.ed25519Spki(), record.mlDsa87Spki());
      opened.put(object.receiptHash, plaintext);
    }
    List<byte[]> plaintexts = new ArrayList<>();
    for (String hash : record.receiptHashes()) {
      byte[] plaintext = opened.get(hash);
      if (plaintext == null) {
        throw new Refusal("disclosure-receipt-set");
      }
      plaintexts.add(plaintext);
    }
    return new Opened(true, null, record.receiptHashes(), Collections.unmodifiableList(plaintexts));
  }

  /**
   * The payload of one envelope that verifies under the policy and is signed by the record's pair.
   * An absent or empty ML-DSA-87 half is {@code pq-signature-missing}; every other envelope fault is
   * {@code disclosure-envelope-unsigned}.
   */
  private static byte[] envelope(JsonNode object, List<byte[][]> pairs, Dispute.VerifiedRecord record) throws Refusal {
    Refusal unsigned = new Refusal("disclosure-envelope-unsigned");
    if (pairs == null || object == null || !object.isObject()) {
      throw unsigned;
    }
    if (!object.has("hybrid")) {
      throw looksClassic(object) ? new Refusal("pq-signature-missing") : unsigned;
    }
    if (!Erasure.isOne(object.get("hybrid"))) {
      throw unsigned;
    }
    Iterator<String> members = object.fieldNames();
    while (members.hasNext()) {
      if (!WRAPPER.contains(members.next())) {
        throw unsigned;
      }
    }
    JsonNode nested = object.get("receipt");
    if (nested == null || !nested.isObject()) {
      throw unsigned;
    }
    JsonNode pqHex = object.get("pqCoseHex");
    if (pqHex == null || (pqHex.isTextual() && pqHex.textValue().isEmpty())) {
      throw new Refusal("pq-signature-missing");
    }
    if (!pqHex.isTextual()) {
      throw unsigned;
    }
    try {
      Cose.Sign1 classic = Erasure.readClassic(nested.get("coseHex"), CTY_SEALED_DISCLOSURE, unsigned.getMessage(), false);
      byte[] classicBytes = Cose.hexBytes(nested.get("coseHex"));
      Cose.Sign1 pq = Erasure.pqSuite(classicBytes, classic, pqHex.textValue(), CTY_SEALED_DISCLOSURE);
      byte[][] chosen = Erasure.pqChosen(classic, pq, pairs);
      if (!Erasure.classicDerOk(classic, chosen[0], CTY_SEALED_DISCLOSURE)) {
        throw unsigned;
      }
      Erasure.pqSignature(pq, chosen[1]);
      if (!Arrays.equals(chosen[0], record.ed25519Spki()) || !Arrays.equals(chosen[1], record.mlDsa87Spki())) {
        throw unsigned;
      }
      return classic.payload();
    } catch (Refusal refusal) {
      throw unsigned;
    }
  }

  private static boolean looksClassic(JsonNode object) {
    for (String name : CLASSIC) {
      if (object.has(name)) {
        return true;
      }
    }
    return false;
  }

  /**
   * One COSE_Encrypt0: the outer structure, the protected header on its own, {@code kid}, {@code
   * kemStatementHash}, {@code receiptHash} and {@code ek} each under its own name, any other label,
   * then {@code alg}.
   */
  private static Parsed parse(byte[] bytes) throws Refusal {
    Object outer;
    try {
      outer = Cbor.decode(bytes);
    } catch (Refusal refusal) {
      boolean size = "cbor-too-large".equals(refusal.getMessage()) && oversizedString(bytes);
      throw new Refusal(size ? "disclosure-too-large" : "disclosure-encoding");
    }
    if (!(outer instanceof List<?> items) || items.size() != 3) {
      throw new Refusal("disclosure-encoding");
    }
    if (!(items.get(0) instanceof Cbor.Bytes protectedBstr) || !(items.get(1) instanceof Cbor.CborMap unprotected)) {
      throw new Refusal("disclosure-encoding");
    }
    // A nil ciphertext is detached content, outside the profile.
    if (!(items.get(2) instanceof Cbor.Bytes ciphertext)) {
      throw new Refusal("disclosure-encoding");
    }
    if (ciphertext.value().length > PLAINTEXT_MAX + TAG_LENGTH) {
      throw new Refusal("disclosure-too-large");
    }
    Cbor.CborMap header = new Cbor.CborMap(List.of());
    if (protectedBstr.value().length > 0) {
      Object decoded;
      try {
        decoded = Cbor.decode(protectedBstr.value());
      } catch (Refusal refusal) {
        throw new Refusal("disclosure-encoding");
      }
      if (!(decoded instanceof Cbor.CborMap map)) {
        throw new Refusal("disclosure-encoding");
      }
      header = map;
    }
    if (!(header.get(HDR_KID) instanceof Cbor.Bytes kid) || kid.value().length == 0 || !utf8(kid.value())) {
      throw new Refusal("disclosure-kid");
    }
    if (!(header.get(LABEL_KEM_STATEMENT_HASH) instanceof Cbor.Bytes statementHash) || statementHash.value().length != HASH_LENGTH) {
      throw new Refusal("disclosure-statement-hash");
    }
    if (!(header.get(LABEL_RECEIPT_HASH) instanceof Cbor.Bytes receiptHash) || receiptHash.value().length != HASH_LENGTH) {
      throw new Refusal("disclosure-receipt-set");
    }
    if (!(unprotected.get(HDR_EK) instanceof Cbor.Bytes ek) || ek.value().length != EK_LENGTH) {
      throw new Refusal("disclosure-ek");
    }
    for (Cbor.Pair pair : header.pairs()) {
      if (!(pair.key() instanceof Long label) || !PROTECTED_LABELS.contains(label)) {
        throw new Refusal("disclosure-header");
      }
    }
    for (Cbor.Pair pair : unprotected.pairs()) {
      if (!Long.valueOf(HDR_EK).equals(pair.key())) {
        throw new Refusal("disclosure-header");
      }
    }
    if (!(header.get(HDR_ALG) instanceof Long alg)) {
      throw new Refusal("disclosure-header");
    }
    if (alg != COSE_ALG_HPKE_MLKEM1024_P384) {
      throw new Refusal("disclosure-alg");
    }
    return new Parsed(
        protectedBstr.value(),
        kid.value(),
        statementHash.value(),
        HEX.formatHex(receiptHash.value()),
        ek.value(),
        ciphertext.value());
  }

  private static boolean utf8(byte[] octets) {
    try {
      StandardCharsets.UTF_8.newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(octets));
      return true;
    } catch (CharacterCodingException e) {
      return false;
    }
  }

  /**
   * Whether walking the item heads in order finds a byte or text string longer than the reader
   * reads. The reader gives {@code cbor-too-large} to that and to other bounds; only this one is a
   * size.
   */
  private static boolean oversizedString(byte[] bytes) {
    int offset = 0;
    long pending = 1;
    while (pending > 0) {
      if (offset >= bytes.length) {
        return false;
      }
      pending--;
      int initial = bytes[offset] & 0xff;
      offset++;
      int major = initial >> 5;
      int info = initial & 0x1f;
      long argument = info;
      if (info >= 24) {
        if (info > 27) {
          return false;
        }
        int size = 1 << (info - 24);
        if (offset + size > bytes.length) {
          return false;
        }
        argument = 0;
        for (int i = 0; i < size; i++) {
          // Past 2^40 every count and length is far above every bound; keep it from overflowing.
          argument = Math.min(argument * 256 + (bytes[offset + i] & 0xff), 1L << 40);
        }
        offset += size;
      }
      if (major == 2 || major == 3) {
        if (argument > Cbor.MAX_STRING) {
          return true;
        }
        offset += (int) argument;
      } else if (major == 4) {
        pending += argument;
      } else if (major == 5) {
        pending += 2 * argument;
      } else if (major == 6) {
        pending += 1;
      }
    }
    return false;
  }

  /** HPKE Base mode on a context of this object's own; any failure is {@code disclosure-open-failed}. */
  private static byte[] hpkeOpen(Parsed object, byte[] recordHash, byte[] privateKey) throws Refusal {
    if (privateKey.length != PRIVATE_KEY_LENGTH) {
      throw new Refusal("disclosure-open-failed");
    }
    byte[] aad = Cbor.encode(List.of("Encrypt0", new Cbor.Bytes(object.protectedBytes), new Cbor.Bytes(recordHash)));
    try {
      HPKE hpke = hpke();
      AsymmetricCipherKeyPair recipient = hpke.deserializePrivateKey(privateKey, null);
      HPKEContext context = hpke.setupBaseR(object.ek, recipient, new byte[0]);
      return context.open(aad, object.ciphertext);
    } catch (InvalidCipherTextException | RuntimeException e) {
      throw new Refusal("disclosure-open-failed");
    }
  }

  /** One opened plaintext. A two-element form carries the PQ half. A compact triple sets {@code triple}. */
  private record Plain(byte[] presentation, byte[] second, byte[] third, boolean triple) {}

  private record Restored(byte[] protectedBytes, byte[] payload, byte[] signature) {}

  /**
   * The padded plaintext {@code {-71011: parts, -71012: pad}}. {@code parts} is {@code [presentation,
   * pqHalf]} or the compact triple {@code [presentation, detachedIssuerHalf, holderPqHalf]}. A key
   * other than the two, a missing key, a total that is not a multiple of 1024, or a pad other than
   * the smallest one of zero octets is {@code disclosure-padding}. The pad is computed from the
   * stored lengths.
   */
  private static Plain sealedPresentation(byte[] plaintext) throws Refusal {
    if (plaintext.length > PLAINTEXT_MAX) {
      throw new Refusal("disclosure-too-large");
    }
    Object value;
    try {
      value = Cbor.decode(plaintext);
    } catch (Refusal refusal) {
      throw new Refusal("disclosure-encoding");
    }
    if (!(value instanceof Cbor.CborMap map)) {
      throw new Refusal("disclosure-encoding");
    }
    for (Cbor.Pair pair : map.pairs()) {
      if (!Long.valueOf(LABEL_PRESENTATION).equals(pair.key()) && !Long.valueOf(LABEL_PAD).equals(pair.key())) {
        throw new Refusal("disclosure-padding");
      }
    }
    if (!map.has(LABEL_PRESENTATION) || !map.has(LABEL_PAD)) {
      throw new Refusal("disclosure-padding");
    }
    if (!(map.get(LABEL_PRESENTATION) instanceof List<?> parts) || parts.isEmpty() || parts.size() > 3) {
      throw new Refusal("disclosure-encoding");
    }
    byte[][] elems = new byte[parts.size()][];
    for (int i = 0; i < parts.size(); i++) {
      if (!(parts.get(i) instanceof Cbor.Bytes item)) {
        throw new Refusal("disclosure-encoding");
      }
      elems[i] = item.value();
    }
    boolean holderAbsent = elems.length == 1
        || (elems.length == 2 && elems[1].length == 0)
        || (elems.length == 3 && elems[2].length == 0);
    if (holderAbsent) {
      throw new Refusal("pq-signature-missing");
    }
    if (!(map.get(LABEL_PAD) instanceof Cbor.Bytes pad)) {
      throw new Refusal("disclosure-encoding");
    }
    int[] lengths = new int[elems.length];
    for (int i = 0; i < elems.length; i++) {
      lengths[i] = elems[i].length;
    }
    if (plaintext.length % PAD_BLOCK != 0 || pad.value().length != padLength(unpaddedLens(lengths))) {
      throw new Refusal("disclosure-padding");
    }
    for (byte octet : pad.value()) {
      if (octet != 0) {
        throw new Refusal("disclosure-padding");
      }
    }
    if (elems.length == 3) {
      return new Plain(elems[0], elems[1], elems[2], true);
    }
    return new Plain(elems[0], elems[1], null, false);
  }

  private static int headLength(long n) {
    if (n < 24) {
      return 1;
    }
    if (n < 0x100) {
      return 2;
    }
    if (n < 0x10000) {
      return 3;
    }
    return n < 0x100000000L ? 5 : 9;
  }

  /**
   * The plaintext map without the pad: the map head, two five-octet keys, the array head, and one
   * byte string for each stored length. The array head is one octet; the forms read here hold two
   * or three elements.
   */
  private static long unpaddedLens(int[] lengths) {
    long n = 1 + 5 + 1 + 5;
    for (int length : lengths) {
      n += headLength(length) + length;
    }
    return n;
  }

  /** The smallest pad whose bstr brings {@code unpadded} octets to a multiple of 1024. */
  private static long padLength(long unpadded) {
    long missing = (PAD_BLOCK - unpadded % PAD_BLOCK) % PAD_BLOCK;
    for (long room : new long[] {missing, missing + PAD_BLOCK}) {
      for (int head = 1; head <= 3; head++) {
        long pad = room - head;
        if (pad >= 0 && headLength(pad) == head) {
          return pad;
        }
      }
    }
    return -1;
  }

  /** {@code {-71011: parts, -71012: pad}} with the smallest pad, for a two- or three-element form. */
  static byte[] paddedPlaintext(byte[]... parts) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(0xa2);
    out.writeBytes(Cbor.encode(LABEL_PRESENTATION));
    out.write(0x80 | parts.length);
    for (byte[] part : parts) {
      out.writeBytes(Cbor.encode(new Cbor.Bytes(part)));
    }
    out.writeBytes(Cbor.encode(LABEL_PAD));
    int[] lengths = new int[parts.length];
    for (int i = 0; i < parts.length; i++) {
      lengths[i] = parts[i].length;
    }
    byte[] pad = new byte[(int) padLength(unpaddedLens(lengths))];
    out.writeBytes(Cbor.encode(new Cbor.Bytes(pad)));
    return out.toByteArray();
  }

  /**
   * The issued SD-CWT a presentation carries in header 13 of its key binding token, with the empty
   * unprotected header it was issued with. A presentation that is not that token is {@code
   * missing-kbt}.
   */
  static byte[] issuedOctets(byte[] presentation) throws Refusal {
    Refusal missing = new Refusal("missing-kbt");
    try {
      if (!(Cbor.decode(presentation) instanceof List<?> kbt)
          || kbt.size() != 4
          || !(kbt.get(0) instanceof Cbor.Bytes p)
          || !(kbt.get(1) instanceof Cbor.CborMap)
          || !(kbt.get(2) instanceof Cbor.Bytes)
          || !(kbt.get(3) instanceof Cbor.Bytes)) {
        throw missing;
      }
      if (!(Cbor.decode(p.value()) instanceof Cbor.CborMap header)
          || !(header.get(HDR_KCWT) instanceof List<?> issued)
          || issued.size() != 4
          || !(issued.get(0) instanceof Cbor.Bytes issuedProtected)
          || !(issued.get(1) instanceof Cbor.CborMap)
          || !(issued.get(2) instanceof Cbor.Bytes payload)
          || !(issued.get(3) instanceof Cbor.Bytes signature)) {
        throw missing;
      }
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      out.write(0x84);
      out.writeBytes(Cbor.encode(issuedProtected));
      out.write(0xa0);
      out.writeBytes(Cbor.encode(payload));
      out.writeBytes(Cbor.encode(signature));
      return out.toByteArray();
    } catch (Refusal refusal) {
      throw missing;
    }
  }

  /** The receipt hash, then the issuer check for this plaintext's form. */
  private static void acceptOpened(byte[] plaintext, String receiptHash, byte[] issuerEd, byte[] issuerPq) throws Refusal {
    Plain plain = sealedPresentation(plaintext);
    byte[] issued = issuedOctets(plain.presentation);
    if (!receiptHash.equals(Cose.objectHash(issued))) {
      throw new Refusal("disclosure-receipt-set");
    }
    String code = plain.triple
        ? verifyCompactTriple(plain.presentation, plain.second, plain.third, issued, issuerEd, issuerPq)
        : verifyTwoElement(plain.second, issued, issuerEd, issuerPq);
    if (!code.isEmpty()) {
      throw new Refusal(code);
    }
  }

  /**
   * Opens one envelope the way {@link #open} opens an object, without asking the disclosure record
   * whether it lists the receipt. A changed issued SD-CWT is not one of the record's receipts, so
   * {@link #open} would refuse it as {@code disclosure-receipt-set} before the issuer check.
   */
  static String openOne(Dispute.VerifiedRecord record, JsonNode policy, byte[] privateKey, JsonNode object) {
    try {
      byte[] payload = envelope(object, Erasure.policy(policy), record);
      Parsed parsed = parse(payload);
      byte[] plaintext = hpkeOpen(parsed, HEX.parseHex(record.recordHash()), privateKey);
      acceptOpened(plaintext, parsed.receiptHash, record.ed25519Spki(), record.mlDsa87Spki());
      return "";
    } catch (Refusal refusal) {
      return refusal.getMessage();
    }
  }

  /**
   * The compact triple. The issuer half's null payload is restored from the issued SD-CWT, then
   * {@link HybridRecords#verifyIssuedHalves} runs, then the holder half under the key claim -71101
   * names.
   */
  static String verifyCompactTriple(
      byte[] presentation, byte[] detached, byte[] holder, byte[] issued, byte[] issuerEd, byte[] issuerPq) {
    Restored restored;
    try {
      restored = restoreIssuerHalf(detached, issued);
    } catch (Refusal refusal) {
      return refusal.getMessage();
    }
    Cose.Sign1 half;
    try {
      half = restoredHalf(restored);
    } catch (Refusal refusal) {
      return refusal.getMessage();
    }
    String code = HybridRecords.verifyIssuedHalves(issued, half, issuerEd, issuerPq);
    if (!code.isEmpty()) {
      return code;
    }
    byte[] rawKey;
    try {
      rawKey = HybridRecords.holderKeyFromIssued(issued);
    } catch (Refusal refusal) {
      return refusal.getMessage();
    }
    return HybridRecords.checkHolderHalf(presentation, holder, rawKey);
  }

  /**
   * The two-element form. The issuer check is {@link HybridRecords#verifyIssuedHalves}. A payload
   * that names claim -71101 has no holder half here, so it is {@code pq-signature-missing}. An
   * unreadable PQ half is {@code pq-signature-bad}.
   */
  private static String verifyTwoElement(byte[] pqHalf, byte[] issued, byte[] issuerEd, byte[] issuerPq) {
    Cose.Sign1 half;
    try {
      half = Cose.parseSign1(pqHalf);
    } catch (Refusal refusal) {
      return "pq-signature-bad";
    }
    String code = HybridRecords.verifyIssuedHalves(issued, half, issuerEd, issuerPq);
    if (!code.isEmpty()) {
      return code;
    }
    if (HybridRecords.issuedNamesHolderKey(issued)) {
      return "pq-signature-missing";
    }
    return "";
  }

  /**
   * A detached issuer half whose payload is the CBOR null. Any other payload is {@code
   * disclosure-encoding}. The payload returned here is the issued SD-CWT's.
   */
  private static Restored restoreIssuerHalf(byte[] detached, byte[] issued) throws Refusal {
    Object top;
    try {
      top = Cbor.decode(detached);
    } catch (Refusal refusal) {
      throw new Refusal("disclosure-encoding");
    }
    if (!(top instanceof List<?> arr) || arr.size() != 4) {
      throw new Refusal("disclosure-encoding");
    }
    if (!(arr.get(0) instanceof Cbor.Bytes protectedBytes)
        || !(arr.get(1) instanceof Cbor.CborMap unprotected)
        || !unprotected.pairs().isEmpty()
        || !(arr.get(2) instanceof Cbor.Null)
        || !(arr.get(3) instanceof Cbor.Bytes signature)
        || signature.value().length == 0) {
      throw new Refusal("disclosure-encoding");
    }
    Cose.Sign1 msg;
    try {
      msg = Cose.parseSign1(issued);
    } catch (Refusal refusal) {
      throw new Refusal("disclosure-encoding");
    }
    if (msg.payload().length == 0) {
      throw new Refusal("disclosure-encoding");
    }
    return new Restored(protectedBytes.value(), msg.payload(), signature.value());
  }

  /** The issuer half with its payload restored. An unreadable protected header is {@code pq-signature-bad}. */
  private static Cose.Sign1 restoredHalf(Restored restored) throws Refusal {
    Object decoded;
    try {
      decoded = Cbor.decode(restored.protectedBytes);
    } catch (Refusal refusal) {
      throw new Refusal("pq-signature-bad");
    }
    if (!(decoded instanceof Cbor.CborMap header)) {
      throw new Refusal("pq-signature-bad");
    }
    return new Cose.Sign1(restored.protectedBytes, header, restored.payload, restored.signature);
  }
}
