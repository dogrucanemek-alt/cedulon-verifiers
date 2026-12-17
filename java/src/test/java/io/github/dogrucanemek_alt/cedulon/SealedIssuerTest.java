package io.github.dogrucanemek_alt.cedulon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Consumer;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.api.Test;

/**
 * Issuer refusals for both sealed plaintext forms. The keys are the ones the Go and Rust sealed
 * tests pin: RFC 8032 section 7.1 test 1 for Ed25519, and ML-DSA-87 from the seed 0x01 repeated.
 * Each of those refusals has a twin here, and so do the six {@code sealed-v2.json} cases.
 */
class SealedIssuerTest {
  private static final HexFormat HEX = HexFormat.of();
  private static final String ED_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
  private static final String PAIR = "cedulon-pair";
  private static final String KBT = "application/kb+cwt";
  private static final JsonNode FILE;

  static {
    try {
      FILE = Verifier.jsonMapper().readTree(Path.of("..", "vectors", "sealed-v2.json").toFile());
    } catch (IOException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  private interface HeaderEdit {
    byte[] edit(byte[] protectedHeader);
  }

  private static byte[] sha256(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(data);
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  private static byte[] sha384(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-384").digest(data);
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  private static byte[] concat(byte[]... parts) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (byte[] part : parts) {
      out.writeBytes(part);
    }
    return out.toByteArray();
  }

  private static boolean endsWith(byte[] value, byte[] suffix) {
    return value.length >= suffix.length
        && Arrays.equals(value, value.length - suffix.length, value.length, suffix, 0, suffix.length);
  }

  private static List<String> texts(JsonNode node) {
    List<String> out = new ArrayList<>();
    node.forEach(item -> out.add(item.textValue()));
    return out;
  }

  private static List<String> hexList(List<byte[]> items) {
    List<String> out = new ArrayList<>();
    items.forEach(item -> out.add(HEX.formatHex(item)));
    return out;
  }

  private static int indexOf(byte[] haystack, byte[] needle) {
    outer:
    for (int i = 0; i + needle.length <= haystack.length; i++) {
      for (int j = 0; j < needle.length; j++) {
        if (haystack[i + j] != needle[j]) {
          continue outer;
        }
      }
      return i;
    }
    return -1;
  }

  /** {@code octets} with the one occurrence of {@code from} replaced by {@code to}. */
  private static byte[] replaceOnce(byte[] octets, byte[] from, byte[] to) {
    int at = -1;
    for (int i = 0; i + from.length <= octets.length; i++) {
      if (Arrays.equals(octets, i, i + from.length, from, 0, from.length)) {
        assertEquals(-1, at, "named more than once");
        at = i;
      }
    }
    assertNotEquals(-1, at, "not named");
    byte[] out = octets.clone();
    System.arraycopy(to, 0, out, at, to.length);
    return out;
  }

  private static byte[] cborHead(int major, long arg) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    int prefix = major << 5;
    if (arg < 24) {
      out.write(prefix | (int) arg);
    } else if (arg < 1L << 8) {
      out.write(prefix | 24);
      out.write((int) arg);
    } else if (arg < 1L << 16) {
      out.write(prefix | 25);
      out.write((int) (arg >> 8));
      out.write((int) arg);
    } else if (arg < 1L << 32) {
      out.write(prefix | 26);
      out.write((int) (arg >> 24));
      out.write((int) (arg >> 16));
      out.write((int) (arg >> 8));
      out.write((int) arg);
    } else {
      throw new AssertionError(arg);
    }
    return out.toByteArray();
  }

  /** Deterministic CBOR, including maps, with keys in increasing encoded order. */
  private static byte[] encodeCbor(Object value) {
    if (value instanceof Cbor.CborMap map) {
      List<byte[]> keys = new ArrayList<>();
      List<byte[]> vals = new ArrayList<>();
      for (Cbor.Pair pair : map.pairs()) {
        keys.add(encodeCbor(pair.key()));
        vals.add(encodeCbor(pair.value()));
      }
      Integer[] order = new Integer[keys.size()];
      for (int i = 0; i < order.length; i++) {
        order[i] = i;
      }
      Arrays.sort(order, (left, right) -> Arrays.compareUnsigned(keys.get(left), keys.get(right)));
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      out.writeBytes(cborHead(5, keys.size()));
      for (int i : order) {
        out.writeBytes(keys.get(i));
        out.writeBytes(vals.get(i));
      }
      return out.toByteArray();
    }
    if (value instanceof List<?> items) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      out.writeBytes(cborHead(4, items.size()));
      for (Object item : items) {
        out.writeBytes(encodeCbor(item));
      }
      return out.toByteArray();
    }
    byte[] encoded = Cbor.encode(value);
    if (encoded == null) {
      throw new AssertionError(value == null ? "null" : value.getClass().getName());
    }
    return encoded;
  }

  private static byte[] sign1(byte[] protectedBytes, byte[] payload, byte[] signature) {
    return concat(
        new byte[] {(byte) 0x84},
        Cbor.encode(new Cbor.Bytes(protectedBytes)),
        new byte[] {(byte) 0xa0},
        Cbor.encode(new Cbor.Bytes(payload)),
        Cbor.encode(new Cbor.Bytes(signature)));
  }

  private static void setHeader(List<Cbor.Pair> pairs, Object key, Object value) {
    for (int i = 0; i < pairs.size(); i++) {
      if (pairs.get(i).key().equals(key)) {
        pairs.set(i, new Cbor.Pair(key, value));
        return;
      }
    }
    pairs.add(new Cbor.Pair(key, value));
  }

  private static void dropHeader(List<Cbor.Pair> pairs, Object key) {
    pairs.removeIf(pair -> pair.key().equals(key));
  }

  private static byte[] editedHeader(byte[] protectedBytes, Consumer<List<Cbor.Pair>> edit) {
    try {
      if (!(Cbor.decode(protectedBytes) instanceof Cbor.CborMap map)) {
        throw new AssertionError("protected header");
      }
      List<Cbor.Pair> pairs = new ArrayList<>(map.pairs());
      edit.accept(pairs);
      byte[] bytes = encodeCbor(new Cbor.CborMap(pairs));
      Cbor.decode(bytes);
      return bytes;
    } catch (Refusal refusal) {
      throw new AssertionError(refusal.getMessage(), refusal);
    }
  }

  private static MLDSAPrivateKeyParameters pqKey(int seed) {
    byte[] octets = new byte[32];
    Arrays.fill(octets, (byte) seed);
    return new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, octets);
  }

  private static byte[] pqRaw(MLDSAPrivateKeyParameters key) {
    return key.getPublicKeyParameters().getEncoded();
  }

  private static byte[] pqDer(byte[] sample, byte[] raw) {
    assertEquals(2614, sample.length);
    byte[] der = Arrays.copyOf(sample, 22);
    return concat(der, raw);
  }

  private static byte[] edDer(byte[] raw) {
    return concat(PublicValue.ED25519_PREFIX, raw);
  }

  private static byte[] pqSign(MLDSAPrivateKeyParameters key, byte[] protectedBytes, byte[] payload) throws Exception {
    MLDSASigner signer = new MLDSASigner();
    signer.init(true, key);
    byte[] tbs = Cose.sigStructure(protectedBytes, payload);
    signer.update(tbs, 0, tbs.length);
    byte[] signature = signer.generateSignature();
    assertEquals(4627, signature.length);
    return signature;
  }

  private static byte[] edSign(Ed25519PrivateKeyParameters key, byte[] protectedBytes, byte[] payload) {
    Ed25519Signer signer = new Ed25519Signer();
    signer.init(true, key);
    byte[] tbs = Cose.sigStructure(protectedBytes, payload);
    signer.update(tbs, 0, tbs.length);
    byte[] signature = signer.generateSignature();
    assertEquals(64, signature.length);
    return signature;
  }

  private static byte[] detachedHalf(MLDSAPrivateKeyParameters key, byte[] protectedBytes, byte[] payload) throws Exception {
    byte[] signature = pqSign(key, protectedBytes, payload);
    return concat(
        new byte[] {(byte) 0x84},
        Cbor.encode(new Cbor.Bytes(protectedBytes)),
        new byte[] {(byte) 0xa0, (byte) 0xf6},
        Cbor.encode(new Cbor.Bytes(signature)));
  }

  private static byte[] recipientKey() {
    JsonNode recipient = FILE.get("recipient");
    byte[] ikm = sha256(recipient.get("seedLabel").textValue().getBytes(StandardCharsets.UTF_8));
    assertEquals(recipient.get("ikm").textValue(), HEX.formatHex(ikm));
    HPKE hpke = Sealed.hpke();
    AsymmetricCipherKeyPair derived = hpke.deriveKeyPair(ikm);
    byte[] secret = hpke.serializePrivateKey(derived.getPrivate());
    assertEquals(recipient.get("privateKey").textValue(), HEX.formatHex(secret));
    assertEquals(recipient.get("publicKey").textValue(), HEX.formatHex(hpke.serializePublicKey(derived.getPublic())));
    return secret;
  }

  private static JsonNode pins() {
    ObjectNode pins = JsonNodeFactory.instance.objectNode();
    pins.putArray("issuerRootPem").add(FILE.at("/keys/issuer/ed25519Spki").textValue());
    pins.putArray("payeeRootPem");
    pins.putArray("arbiterPem");
    return pins;
  }

  private static Dispute.VerifiedRecord verified(JsonNode group) {
    Dispute.Disclosed disclosed = Dispute.verifyDisclosureWithPair(
        group.get("disclosure"), group.get("opening"), FILE.get("policy"), pins(), group.get("heldReceiptHashes"));
    assertTrue(disclosed.ok(), group.get("id").textValue() + ": " + disclosed.code());
    assertEquals(group.at("/record/disclosureRecordHash").textValue(), disclosed.record().recordHash());
    return disclosed.record();
  }

  private static List<byte[]> presentedParts(byte[] raw) throws Refusal {
    if (!(Cbor.decode(raw) instanceof Cbor.CborMap map) || !(map.get(-71011L) instanceof List<?> list)) {
      throw new AssertionError("presentation");
    }
    List<byte[]> parts = new ArrayList<>();
    for (Object item : list) {
      if (!(item instanceof Cbor.Bytes bytes)) {
        throw new AssertionError("part");
      }
      parts.add(bytes.value());
    }
    return parts;
  }

  private static byte[] recordHash(Dispute.VerifiedRecord record) {
    return HEX.parseHex(record.recordHash());
  }

  /**
   * {@code plaintext} sealed under the protected header of {@code object}, after {@code edit}. The
   * envelope is signed again by the issuer pair the file's seeds name.
   */
  private static JsonNode resealed(JsonNode object, byte[] plaintext, byte[] recordHash, HeaderEdit edit) throws Exception {
    Ed25519PrivateKeyParameters ed = new Ed25519PrivateKeyParameters(HEX.parseHex(ED_SEED), 0);
    MLDSAPrivateKeyParameters pq = pqKey(1);
    assertArrayEquals(
        PublicValue.spkiDer(FILE.at("/keys/issuer/ed25519Spki").textValue()),
        edDer(ed.generatePublicKey().getEncoded()));
    assertArrayEquals(
        PublicValue.spkiDer(FILE.at("/keys/issuer/mlDsa87Spki").textValue()),
        concat(PublicValue.MLDSA87_PREFIX, pqRaw(pq)));

    byte[] classicOctets = HEX.parseHex(object.at("/receipt/coseHex").textValue());
    byte[] pqOctets = HEX.parseHex(object.get("pqCoseHex").textValue());
    Cose.Sign1 classic = Cose.parseSign1(classicOctets);
    Cose.Sign1 pqHalf = Cose.parseSign1(pqOctets);
    assertArrayEquals(classicOctets, sign1(classic.protectedBytes(), classic.payload(), classic.signature()));
    assertArrayEquals(pqOctets, sign1(pqHalf.protectedBytes(), pqHalf.payload(), pqHalf.signature()));
    if (!(Cbor.decode(classic.payload()) instanceof List<?> encrypt) || !(encrypt.get(0) instanceof Cbor.Bytes header)) {
      throw new AssertionError("encrypt0");
    }
    byte[] protectedHeader = edit.edit(header.value());

    HPKE hpke = Sealed.hpke();
    HPKEContextWithEncapsulation sender =
        hpke.setupBaseS(hpke.deserializePublicKey(HEX.parseHex(FILE.at("/recipient/publicKey").textValue())), new byte[0]);
    byte[] aad = Cbor.encode(List.of("Encrypt0", new Cbor.Bytes(protectedHeader), new Cbor.Bytes(recordHash)));
    byte[] ciphertext = sender.seal(aad, plaintext);
    byte[] encapsulated = sender.getEncapsulation();
    assertEquals(1665, encapsulated.length);
    byte[] payload = concat(
        new byte[] {(byte) 0x83},
        Cbor.encode(new Cbor.Bytes(protectedHeader)),
        new byte[] {(byte) 0xa1},
        Cbor.encode(-4L),
        Cbor.encode(new Cbor.Bytes(encapsulated)),
        Cbor.encode(new Cbor.Bytes(ciphertext)));

    byte[] newClassic = sign1(classic.protectedBytes(), payload, edSign(ed, classic.protectedBytes(), payload));
    byte[] pqProtected = replaceOnce(pqHalf.protectedBytes(), sha384(classicOctets), sha384(newClassic));
    ObjectNode envelope = object.deepCopy();
    envelope.putObject("receipt").put("coseHex", HEX.formatHex(newClassic));
    envelope.put("pqCoseHex", HEX.formatHex(sign1(pqProtected, payload, pqSign(pq, pqProtected, payload))));
    return envelope;
  }

  private static Sealed.Opened openGroup(JsonNode group, Dispute.VerifiedRecord record, byte[] key, JsonNode sealed) {
    return Sealed.open(record, FILE.get("policy"), group.get("kemStatementHash").textValue(), key, sealed);
  }

  private static void wantRefusal(Sealed.Opened got, String code) {
    assertFalse(got.ok());
    assertEquals(code, got.code());
    assertTrue(got.plaintexts().isEmpty());
    assertTrue(got.receiptHashes().isEmpty());
  }

  private static void wantCode(String got, String code) {
    assertEquals(code, got);
  }

  /**
   * Each group opens under its own record. An opened case matches the receipt hashes and the
   * plaintext octets. Claims are not returned.
   */
  @Test
  void sealedV2Cases() throws Exception {
    assertEquals(2, FILE.get("groups").size());
    byte[] key = recipientKey();
    int seen = 0;
    for (JsonNode group : FILE.get("groups")) {
      Dispute.VerifiedRecord record = verified(group);
      for (JsonNode one : group.get("cases")) {
        String id = one.get("id").textValue();
        seen++;
        Sealed.Opened got = openGroup(group, record, key, one.get("sealed"));
        JsonNode expected = one.get("expected");
        if ("opened".equals(expected.get("verdict").textValue())) {
          List<String> hashes = new ArrayList<>();
          expected.get("receipts").forEach(row -> hashes.add(row.get("receiptHash").textValue()));
          assertTrue(expected.get("receipts").get(0).has("claims"), id);
          assertTrue(got.ok(), id + ": " + got.code());
          assertNull(got.code(), id);
          assertEquals(record.receiptHashes(), got.receiptHashes(), id);
          assertEquals(hashes, got.receiptHashes(), id);
          assertEquals(texts(expected.get("plaintexts")), hexList(got.plaintexts()), id);
          List<byte[]> parts = presentedParts(got.plaintexts().get(0));
          assertEquals("compact".equals(id) ? 3 : 2, parts.size(), id);
        } else {
          assertEquals("refused", expected.get("verdict").textValue(), id);
          wantRefusal(got, expected.get("code").textValue());
        }
      }
    }
    assertEquals(6, seen);
  }

  private static final class CompactFx {
    private JsonNode group;
    private JsonNode object;
    private Dispute.VerifiedRecord record;
    private byte[] privateKey;
    private byte[] presentation;
    private byte[] detached;
    private byte[] holder;
    private byte[] issued;
    private byte[] protectedBytes;
    private byte[] payload;
    private byte[] issuerEd;
    private byte[] issuerPq;
    private MLDSAPrivateKeyParameters key;
    private byte[] otherIssued;
  }

  private static CompactFx loadCompact() throws Exception {
    CompactFx fx = new CompactFx();
    fx.privateKey = recipientKey();
    for (JsonNode group : FILE.get("groups")) {
      for (JsonNode one : group.get("cases")) {
        if (!"opened".equals(one.at("/expected/verdict").textValue())) {
          continue;
        }
        byte[] raw = HEX.parseHex(one.at("/expected/plaintexts/0").textValue());
        List<byte[]> parts = presentedParts(raw);
        if (parts.size() == 3 && fx.presentation == null) {
          assertArrayEquals(raw, Sealed.paddedPlaintext(parts.get(0), parts.get(1), parts.get(2)));
          if (!(Cbor.decode(parts.get(1)) instanceof List<?> top) || !(top.get(2) instanceof Cbor.Null)) {
            throw new AssertionError("issuer half payload is not null");
          }
          fx.group = group;
          fx.object = one.get("sealed").get(0);
          fx.record = verified(group);
          fx.presentation = parts.get(0);
          fx.detached = parts.get(1);
          fx.holder = parts.get(2);
          fx.protectedBytes = ((Cbor.Bytes) top.get(0)).value();
        }
        if (parts.size() == 2 && fx.otherIssued == null) {
          fx.otherIssued = Sealed.issuedOctets(parts.get(0));
        }
      }
    }
    assertNotEquals(null, fx.presentation, "compact triple");
    assertNotEquals(null, fx.otherIssued, "the other issued receipt");
    fx.issued = Sealed.issuedOctets(fx.presentation);
    fx.payload = Cose.parseSign1(fx.issued).payload();
    fx.issuerEd = fx.record.ed25519Spki();
    fx.issuerPq = fx.record.mlDsa87Spki();
    fx.key = pqKey(1);
    assertTrue(endsWith(fx.issuerPq, pqRaw(fx.key)), "the seed is not the ML-DSA-87 key the test pins");
    return fx;
  }

  private static Sealed.Opened openEditedHalf(CompactFx fx, byte[] protectedBytes, byte[] payload) throws Exception {
    byte[] detached = detachedHalf(fx.key, protectedBytes, payload);
    byte[] plain = Sealed.paddedPlaintext(fx.presentation, detached, fx.holder);
    JsonNode object = resealed(fx.object, plain, recordHash(fx.record), header -> header);
    return openGroup(fx.group, fx.record, fx.privateKey, JsonNodeFactory.instance.arrayNode().add(object));
  }

  private static byte[] pairBound(byte[] protectedBytes, byte[] classic) {
    byte[] digest = sha384(classic);
    return editedHeader(protectedBytes, pairs -> {
      Object value = null;
      for (Cbor.Pair pair : pairs) {
        if (PAIR.equals(pair.key())) {
          value = pair.value();
        }
      }
      assertTrue(value instanceof List<?>, "pair");
      List<Object> arr = new ArrayList<>((List<?>) value);
      arr.set(2, new Cbor.Bytes(digest));
      setHeader(pairs, PAIR, arr);
    });
  }

  /** Claim -70012, from settled to aborted, inside the original definite-length text. */
  private static byte[] outcomeAborted(byte[] payload) {
    byte[] marker = new byte[] {0x3a, 0x00, 0x01, 0x11, 0x7b, 0x67};
    int at = indexOf(payload, marker);
    assertNotEquals(-1, at, "outcome");
    int start = at + marker.length;
    assertArrayEquals("settled".getBytes(StandardCharsets.US_ASCII), Arrays.copyOfRange(payload, start, start + 7), "outcome");
    byte[] out = payload.clone();
    System.arraycopy("aborted".getBytes(StandardCharsets.US_ASCII), 0, out, start, 7);
    assertFalse(Arrays.equals(out, payload), "the issued payload did not change");
    return out;
  }

  /**
   * A detached issuer half whose pair digest is SHA-384 of {@code issued} and whose ML-DSA-87
   * signature covers {@code payload}. That signature must verify, and the pinned Ed25519 key must
   * reject {@code issued}.
   */
  private static byte[] rebound(CompactFx fx, byte[] issued, byte[] payload) throws Exception {
    byte[] protectedBytes = pairBound(fx.protectedBytes, issued);
    byte[] detached = detachedHalf(fx.key, protectedBytes, payload);
    List<?> top = (List<?>) Cbor.decode(detached);
    byte[] signature = ((Cbor.Bytes) top.get(3)).value();
    assertEquals("", HybridRecords.blindedHeaderProblem(issued, protectedBytes, payload), "header setup");
    assertTrue(
        HybridRecords.pqSignatureOk(fx.issuerPq, protectedBytes, payload, signature),
        "the ML-DSA-87 signature does not verify");
    Cose.Sign1 issuedMsg = Cose.parseSign1(issued);
    assertFalse(
        HybridRecords.edSignatureOk(fx.issuerEd, issuedMsg.protectedBytes(), issuedMsg.payload(), issuedMsg.signature()),
        "the classic signature verifies under the pinned key");
    return detached;
  }

  /**
   * The restored issuer half is signed by the ML-DSA-87 key this test pins. A header or pair fault
   * is {@code pq-suite-mismatch} from the profile, and {@code issuer-key-mismatch} when the kid is
   * another key's.
   */
  @Test
  void restoredIssuerHalfHeader() throws Exception {
    CompactFx fx = loadCompact();
    assertFalse(Arrays.equals(fx.issued, fx.otherIssued), "the other receipt is the compact receipt");

    Sealed.Opened signed = openEditedHalf(fx, fx.protectedBytes, fx.payload);
    assertTrue(signed.ok(), "signed header: " + signed.code());
    assertNull(signed.code());

    byte[] wrongAlg = editedHeader(fx.protectedBytes, header -> setHeader(header, 1L, -49L));
    wantRefusal(openEditedHalf(fx, wrongAlg, fx.payload), "pq-suite-mismatch");

    byte[] wrongType = editedHeader(fx.protectedBytes, header -> setHeader(header, 3L, KBT));
    wantRefusal(openEditedHalf(fx, wrongType, fx.payload), "pq-suite-mismatch");

    MLDSAPrivateKeyParameters other = pqKey(2);
    byte[] der = pqDer(fx.issuerPq, pqRaw(other));
    byte[] kid = Cose.kidOf(der);
    assertFalse(Arrays.equals(kid, Cose.kidOf(fx.issuerPq)), "the other key has the pinned kid");
    byte[] otherKid = editedHeader(fx.protectedBytes, header -> setHeader(header, 4L, new Cbor.Bytes(kid)));
    wantRefusal(openEditedHalf(fx, otherKid, fx.payload), "issuer-key-mismatch");

    byte[] extra = editedHeader(fx.protectedBytes, header -> setHeader(header, 7L, 1L));
    wantRefusal(openEditedHalf(fx, extra, fx.payload), "pq-suite-mismatch");

    byte[] digest = sha384(fx.otherIssued);
    byte[] otherReceipt = editedHeader(fx.protectedBytes, header -> {
      Object value = null;
      for (Cbor.Pair pair : header) {
        if (PAIR.equals(pair.key())) {
          value = pair.value();
        }
      }
      assertTrue(value instanceof List<?>, "pair");
      List<Object> arr = new ArrayList<>((List<?>) value);
      arr.set(2, new Cbor.Bytes(digest));
      setHeader(header, PAIR, arr);
    });
    wantRefusal(openEditedHalf(fx, otherReceipt, fx.payload), "pq-suite-mismatch");

    // The signature covers the changed payload and still verifies. The pair label still names the
    // original issued receipt, so the pair check refuses it.
    byte[] payload = outcomeAborted(fx.payload);
    Cose.Sign1 issuedMsg = Cose.parseSign1(fx.issued);
    byte[] issued = sign1(issuedMsg.protectedBytes(), payload, issuedMsg.signature());
    byte[] detached = detachedHalf(fx.key, fx.protectedBytes, payload);
    wantCode(
        Sealed.verifyCompactTriple(fx.presentation, detached, fx.holder, issued, fx.issuerEd, fx.issuerPq),
        "pq-suite-mismatch");
  }

  private static final class TwoFx {
    private JsonNode group;
    private JsonNode object;
    private JsonNode sealed;
    private Dispute.VerifiedRecord record;
    private byte[] privateKey;
    private byte[] presentation;
    private byte[] pq;
    private byte[] issued;
    private byte[] issuerEd;
    private byte[] issuerPq;
    private MLDSAPrivateKeyParameters key;
  }

  private static TwoFx loadTwo() throws Exception {
    TwoFx fx = new TwoFx();
    fx.privateKey = recipientKey();
    for (JsonNode group : FILE.get("groups")) {
      for (JsonNode one : group.get("cases")) {
        if (!"opened".equals(one.at("/expected/verdict").textValue())) {
          continue;
        }
        byte[] raw = HEX.parseHex(one.at("/expected/plaintexts/0").textValue());
        List<byte[]> parts = presentedParts(raw);
        if (parts.size() != 2 || fx.presentation != null) {
          continue;
        }
        assertArrayEquals(raw, Sealed.paddedPlaintext(parts.get(0), parts.get(1)));
        fx.group = group;
        fx.sealed = one.get("sealed");
        fx.object = fx.sealed.get(0);
        fx.record = verified(group);
        fx.presentation = parts.get(0);
        fx.pq = parts.get(1);
      }
    }
    assertNotEquals(null, fx.presentation, "two-element plaintext");
    fx.issued = Sealed.issuedOctets(fx.presentation);
    byte[] payload = Cose.parseSign1(fx.issued).payload();
    Cose.Sign1 pq = Cose.parseSign1(fx.pq);
    assertArrayEquals(payload, pq.payload(), "the PQ half payload is not the issued payload");
    fx.issuerEd = fx.record.ed25519Spki();
    fx.issuerPq = fx.record.mlDsa87Spki();
    fx.key = pqKey(1);
    assertTrue(endsWith(fx.issuerPq, pqRaw(fx.key)), "the seed is not the ML-DSA-87 key the test pins");
    assertTrue(
        HybridRecords.pqSignatureOk(fx.issuerPq, pq.protectedBytes(), pq.payload(), pq.signature()),
        "the pinned key does not verify the PQ half");
    return fx;
  }

  private static byte[] replaceIssued(byte[] presentation, byte[] issued) throws Exception {
    Cose.Sign1 msg = Cose.parseSign1(issued);
    if (!(Cbor.decode(presentation) instanceof List<?> arr) || arr.size() != 4) {
      throw new AssertionError("presentation");
    }
    if (!(arr.get(0) instanceof Cbor.Bytes protectedBytes)
        || !(arr.get(2) instanceof Cbor.Bytes payload)
        || !(arr.get(3) instanceof Cbor.Bytes signature)) {
      throw new AssertionError("presentation");
    }
    byte[] headerBytes = editedHeader(protectedBytes.value(), pairs -> {
      Object kcwt = null;
      for (Cbor.Pair pair : pairs) {
        if (Long.valueOf(13L).equals(pair.key())) {
          kcwt = pair.value();
        }
      }
      assertTrue(kcwt instanceof List<?>, "kcwt");
      List<?> parts = (List<?>) kcwt;
      assertEquals(4, parts.size());
      List<Object> next = new ArrayList<>(parts);
      next.set(0, new Cbor.Bytes(msg.protectedBytes()));
      next.set(1, new Cbor.CborMap(List.of()));
      next.set(2, new Cbor.Bytes(msg.payload()));
      next.set(3, new Cbor.Bytes(msg.signature()));
      setHeader(pairs, 13L, next);
    });
    byte[] out = concat(
        new byte[] {(byte) 0x84},
        Cbor.encode(new Cbor.Bytes(headerBytes)),
        encodeCbor(arr.get(1)),
        Cbor.encode(payload),
        Cbor.encode(signature));
    assertArrayEquals(issued, Sealed.issuedOctets(out), "replaced presentation does not carry the issued SD-CWT");
    return out;
  }

  private static String openTwo(TwoFx fx, byte[] presentation, byte[] pq, byte[] issued) throws Exception {
    assertArrayEquals(issued, Sealed.issuedOctets(presentation), "presentation issued octets");
    byte[] sum = sha256(issued);
    byte[] plain = Sealed.paddedPlaintext(presentation, pq);
    JsonNode object = resealed(fx.object, plain, recordHash(fx.record), header -> editedHeader(header, pairs ->
        setHeader(pairs, -71002L, new Cbor.Bytes(sum))));
    return Sealed.openOne(fx.record, FILE.get("policy"), fx.privateKey, object);
  }

  private static byte[] resignTwo(TwoFx fx, byte[] issued, byte[] payload) throws Exception {
    Cose.Sign1 msg = Cose.parseSign1(fx.pq);
    byte[] protectedBytes = pairBound(msg.protectedBytes(), issued);
    byte[] signature = pqSign(fx.key, protectedBytes, payload);
    assertTrue(
        HybridRecords.pqSignatureOk(fx.issuerPq, protectedBytes, payload, signature),
        "the ML-DSA-87 signature does not verify");
    Cose.Sign1 issuedMsg = Cose.parseSign1(issued);
    assertFalse(
        HybridRecords.edSignatureOk(fx.issuerEd, issuedMsg.protectedBytes(), issuedMsg.payload(), issuedMsg.signature()),
        "the classic signature verifies under the pinned key");
    return sign1(protectedBytes, payload, signature);
  }

  private static Ed25519PrivateKeyParameters pinnedEd25519(byte[] pinned) {
    Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(HEX.parseHex(ED_SEED), 0);
    assertTrue(endsWith(pinned, key.generatePublicKey().getEncoded()), "the seed is not the pinned Ed25519 key");
    return key;
  }

  private static Ed25519PrivateKeyParameters otherEd25519(byte[] pinned) {
    byte[] seed = new byte[32];
    Arrays.fill(seed, (byte) 3);
    Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(seed, 0);
    assertFalse(endsWith(pinned, key.generatePublicKey().getEncoded()), "the other key is the pinned key");
    return key;
  }

  /**
   * The issued SD-CWT's Ed25519 signature is checked under the pinned key in both plaintext forms.
   * A bad classic half is {@code classic-signature-bad}.
   */
  @Test
  void sealedIssuedClassic() throws Exception {
    CompactFx fx = loadCompact();
    assertEquals("", Sealed.verifyCompactTriple(fx.presentation, fx.detached, fx.holder, fx.issued, fx.issuerEd, fx.issuerPq));
    Sealed.Opened compact = openEditedHalf(fx, fx.protectedBytes, fx.payload);
    assertTrue(compact.ok(), "compact valid: " + compact.code());

    Cose.Sign1 issuedMsg = Cose.parseSign1(fx.issued);
    byte[] payload = outcomeAborted(issuedMsg.payload());
    byte[] issued = sign1(issuedMsg.protectedBytes(), payload, issuedMsg.signature());
    byte[] detached = rebound(fx, issued, payload);
    wantCode(
        Sealed.verifyCompactTriple(fx.presentation, detached, fx.holder, issued, fx.issuerEd, fx.issuerPq),
        "classic-signature-bad");

    Ed25519PrivateKeyParameters other = otherEd25519(fx.issuerEd);
    byte[] signature = edSign(other, issuedMsg.protectedBytes(), issuedMsg.payload());
    byte[] otherDer = edDer(other.generatePublicKey().getEncoded());
    assertTrue(
        HybridRecords.edSignatureOk(otherDer, issuedMsg.protectedBytes(), issuedMsg.payload(), signature),
        "the other key's signature does not verify");
    issued = sign1(issuedMsg.protectedBytes(), issuedMsg.payload(), signature);
    detached = rebound(fx, issued, issuedMsg.payload());
    wantCode(
        Sealed.verifyCompactTriple(fx.presentation, detached, fx.holder, issued, fx.issuerEd, fx.issuerPq),
        "classic-signature-bad");

    TwoFx two = loadTwo();
    Sealed.Opened opened = openGroup(two.group, two.record, two.privateKey, two.sealed);
    assertTrue(opened.ok(), "two-element valid: " + opened.code());
    assertEquals("", openTwo(two, two.presentation, two.pq, two.issued));

    issuedMsg = Cose.parseSign1(two.issued);
    payload = outcomeAborted(issuedMsg.payload());
    issued = sign1(issuedMsg.protectedBytes(), payload, issuedMsg.signature());
    byte[] pq = resignTwo(two, issued, payload);
    byte[] presentation = replaceIssued(two.presentation, issued);
    wantCode(openTwo(two, presentation, pq, issued), "classic-signature-bad");

    other = otherEd25519(two.issuerEd);
    signature = edSign(other, issuedMsg.protectedBytes(), issuedMsg.payload());
    issued = sign1(issuedMsg.protectedBytes(), issuedMsg.payload(), signature);
    pq = resignTwo(two, issued, issuedMsg.payload());
    presentation = replaceIssued(two.presentation, issued);
    wantCode(openTwo(two, presentation, pq, issued), "classic-signature-bad");
  }

  /**
   * Re-signs the issued SD-CWT under {@code edit} with the pinned Ed25519 key, rebinds the PQ half
   * to those bytes, and re-signs that half. Both signatures verify. {@code detail} is the profile
   * fault that remains.
   */
  private static byte[][] issuedRebound(TwoFx fx, Consumer<List<Cbor.Pair>> edit, String detail) throws Exception {
    Cose.Sign1 msg = Cose.parseSign1(fx.issued);
    byte[] protectedBytes = editedHeader(msg.protectedBytes(), edit);
    Ed25519PrivateKeyParameters key = pinnedEd25519(fx.issuerEd);
    byte[] signature = edSign(key, protectedBytes, msg.payload());
    assertTrue(
        HybridRecords.edSignatureOk(fx.issuerEd, protectedBytes, msg.payload(), signature),
        "the pinned key does not verify the issued signature");
    byte[] issued = sign1(protectedBytes, msg.payload(), signature);
    assertFalse(Arrays.equals(issued, fx.issued), "the issued SD-CWT did not change");
    Cose.Sign1 pqMsg = Cose.parseSign1(fx.pq);
    byte[] pqProtected = pairBound(pqMsg.protectedBytes(), issued);
    byte[] pqSignature = pqSign(fx.key, pqProtected, msg.payload());
    assertTrue(
        HybridRecords.pqSignatureOk(fx.issuerPq, pqProtected, msg.payload(), pqSignature),
        "the ML-DSA-87 signature does not verify");
    byte[] pq = sign1(pqProtected, msg.payload(), pqSignature);
    assertEquals(detail, HybridRecords.blindedProfileDetail(issued, pq), "profile setup");
    return new byte[][] {replaceIssued(fx.presentation, issued), pq, issued};
  }

  /**
   * The two-element form runs the issuer checks the compact path runs. A PQ half whose header is
   * wrong, whose pair names another receipt, or whose ML-DSA-87 signature does not verify is
   * refused with that check's code. An issued SD-CWT signed by the pinned Ed25519 key under another
   * alg or content type is {@code pq-suite-mismatch}.
   */
  @Test
  void twoElementIssuerHalf() throws Exception {
    TwoFx two = loadTwo();
    byte[] other = loadCompact().issued;
    assertFalse(Arrays.equals(other, two.issued), "the other receipt is the two-element receipt");

    Sealed.Opened opened = openGroup(two.group, two.record, two.privateKey, two.sealed);
    assertTrue(opened.ok(), "valid: " + opened.code());
    assertEquals("", openTwo(two, two.presentation, two.pq, two.issued));

    Cose.Sign1 msg = Cose.parseSign1(two.pq);
    byte[] protectedBytes = editedHeader(msg.protectedBytes(), header -> setHeader(header, 1L, -49L));
    byte[] signature = pqSign(two.key, protectedBytes, msg.payload());
    assertTrue(
        HybridRecords.pqSignatureOk(two.issuerPq, protectedBytes, msg.payload(), signature),
        "the ML-DSA-87 signature does not verify");
    byte[] pq = sign1(protectedBytes, msg.payload(), signature);
    assertEquals("pq-alg", HybridRecords.blindedProfileDetail(two.issued, pq));
    wantCode(openTwo(two, two.presentation, pq, two.issued), "pq-suite-mismatch");

    byte[] digest = sha384(other);
    protectedBytes = editedHeader(msg.protectedBytes(), header -> {
      Object value = null;
      for (Cbor.Pair pair : header) {
        if (PAIR.equals(pair.key())) {
          value = pair.value();
        }
      }
      assertTrue(value instanceof List<?>, "pair");
      List<Object> arr = new ArrayList<>((List<?>) value);
      arr.set(2, new Cbor.Bytes(digest));
      setHeader(header, PAIR, arr);
    });
    signature = pqSign(two.key, protectedBytes, msg.payload());
    assertTrue(HybridRecords.pqSignatureOk(two.issuerPq, protectedBytes, msg.payload(), signature));
    pq = sign1(protectedBytes, msg.payload(), signature);
    assertEquals("pair-digest", HybridRecords.blindedProfileDetail(two.issued, pq));
    wantCode(openTwo(two, two.presentation, pq, two.issued), "pq-suite-mismatch");

    MLDSAPrivateKeyParameters otherKey = pqKey(2);
    signature = pqSign(otherKey, msg.protectedBytes(), msg.payload());
    assertEquals(msg.signature().length, signature.length);
    assertFalse(
        HybridRecords.pqSignatureOk(two.issuerPq, msg.protectedBytes(), msg.payload(), signature),
        "the other signature is not a full signature the pinned key rejects");
    pq = sign1(msg.protectedBytes(), msg.payload(), signature);
    assertEquals("", HybridRecords.blindedProfileDetail(two.issued, pq));
    wantCode(openTwo(two, two.presentation, pq, two.issued), "pq-signature-bad");

    byte[][] alg = issuedRebound(two, header -> setHeader(header, 1L, -8L), "classic-alg");
    wantCode(openTwo(two, alg[0], alg[1], alg[2]), "pq-suite-mismatch");

    byte[][] contentType = issuedRebound(two, header -> {
      setHeader(header, 3L, KBT);
      dropHeader(header, 16L);
      dropHeader(header, 170L);
    }, "content-type");
    wantCode(openTwo(two, contentType[0], contentType[1], contentType[2]), "pq-suite-mismatch");
  }
}
