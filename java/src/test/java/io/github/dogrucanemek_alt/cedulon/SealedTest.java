package io.github.dogrucanemek_alt.cedulon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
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
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.hpke.HPKEContext;
import org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.api.Test;

/**
 * Sealed disclosures. This file reads vectors/sealed-v1.json: the draft-ietf-hpke-pq-05 A.6
 * known-answer test, the recipient's KEM key, and the eight sealed cases opened against the
 * disclosure record that verified.
 */
class SealedTest {
  private static final HexFormat HEX = HexFormat.of();
  private static final JsonNode FILE;

  static {
    try {
      FILE = Verifier.jsonMapper().readTree(Path.of("..", "vectors", "sealed-v1.json").toFile());
    } catch (IOException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  private static byte[] hex(JsonNode node) {
    return HEX.parseHex(node.textValue());
  }

  private static List<String> texts(JsonNode node) {
    List<String> out = new ArrayList<>();
    node.forEach(item -> out.add(item.textValue()));
    return out;
  }

  private static byte[] sha256(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(data);
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  /** The plaintext, or null when the context refuses the ciphertext. */
  private static byte[] opened(HPKEContext context, byte[] aad, byte[] ct) {
    try {
      return context.open(aad, ct);
    } catch (InvalidCipherTextException e) {
      return null;
    }
  }

  @Test
  void a6KnownAnswer() {
    JsonNode kat = FILE.get("kat");
    JsonNode setup = kat.get("setup");
    assertEquals(0, setup.get("mode").intValue());
    assertEquals(0x51, setup.get("kem_id").intValue());
    assertEquals(2, setup.get("kdf_id").intValue());
    assertEquals(2, setup.get("aead_id").intValue());
    HPKE hpke = Sealed.hpke();
    AsymmetricCipherKeyPair pair = hpke.deriveKeyPair(hex(setup.get("ikmR")));
    assertEquals(setup.get("skRm").textValue(), HEX.formatHex(hpke.serializePrivateKey(pair.getPrivate())));
    assertEquals(setup.get("pkRm").textValue(), HEX.formatHex(hpke.serializePublicKey(pair.getPublic())));
    byte[] enc = hex(setup.get("enc"));
    byte[] info = hex(setup.get("info"));

    // All ten in sequence order, on one context.
    JsonNode encryptions = kat.get("encryptions");
    assertEquals(10, encryptions.size());
    HPKEContext ordered = hpke.setupBaseR(enc, pair, info);
    for (int i = 0; i < encryptions.size(); i++) {
      JsonNode entry = encryptions.get(i);
      assertEquals(i, entry.get("sequence number").intValue());
      assertArrayEquals(hex(entry.get("pt")), opened(ordered, hex(entry.get("aad")), hex(entry.get("ct"))), "encryption " + i);
    }
    JsonNode exports = kat.get("exports");
    assertEquals(5, exports.size());
    int exact = 0;
    for (JsonNode entry : exports) {
      byte[] value = ordered.export(hex(entry.get("exporter_context")), entry.get("L").intValue());
      assertEquals(entry.get("exported_value").textValue(), HEX.formatHex(value));
      exact++;
    }
    assertEquals(5, exact);

    // Entry zero opens as the first message of a context of its own; entry one does not.
    JsonNode zero = encryptions.get(0);
    JsonNode one = encryptions.get(1);
    HPKEContext first = hpke.setupBaseR(enc, pair, info);
    assertArrayEquals(hex(zero.get("pt")), opened(first, hex(zero.get("aad")), hex(zero.get("ct"))), "entry zero alone");
    HPKEContext second = hpke.setupBaseR(enc, pair, info);
    assertNull(opened(second, hex(one.get("aad")), hex(one.get("ct"))), "entry one alone");
  }

  /** The recipient's private key: DeriveKeyPair of the SHA-256 of the UTF-8 seed label, serialized. */
  private static byte[] recipientKey() {
    JsonNode recipient = FILE.get("recipient");
    byte[] ikm = sha256(recipient.get("seedLabel").textValue().getBytes(StandardCharsets.UTF_8));
    HPKE hpke = Sealed.hpke();
    return hpke.serializePrivateKey(hpke.deriveKeyPair(ikm).getPrivate());
  }

  @Test
  void recipientKeyFollowsTheFileDerivation() {
    JsonNode recipient = FILE.get("recipient");
    byte[] ikm = sha256(recipient.get("seedLabel").textValue().getBytes(StandardCharsets.UTF_8));
    assertEquals(recipient.get("ikm").textValue(), HEX.formatHex(ikm));
    HPKE hpke = Sealed.hpke();
    AsymmetricCipherKeyPair derived = hpke.deriveKeyPair(ikm);
    assertEquals(recipient.get("privateKey").textValue(), HEX.formatHex(hpke.serializePrivateKey(derived.getPrivate())));
    assertEquals(recipient.get("publicKey").textValue(), HEX.formatHex(hpke.serializePublicKey(derived.getPublic())));
    assertEquals(recipient.get("privateKey").textValue(), HEX.formatHex(recipientKey()));
    // The hash taken directly as the private seed is another key.
    AsymmetricCipherKeyPair direct = hpke.deserializePrivateKey(ikm, null);
    assertNotEquals(recipient.get("publicKey").textValue(), HEX.formatHex(hpke.serializePublicKey(direct.getPublic())));
  }

  /** The pins the record and its opening are verified under: the issuer's Ed25519 key as root. */
  private static JsonNode pins() {
    ObjectNode pins = JsonNodeFactory.instance.objectNode();
    pins.putArray("issuerRootPem").add(FILE.at("/keys/issuer/ed25519Spki").textValue());
    pins.putArray("payeeRootPem");
    pins.putArray("arbiterPem");
    return pins;
  }

  private static Dispute.Disclosed disclosed(JsonNode record) {
    return Dispute.verifyDisclosureWithPair(record, FILE.get("opening"), FILE.get("policy"), pins(), FILE.get("heldReceiptHashes"));
  }

  private static Dispute.VerifiedRecord verifiedRecord() {
    Dispute.Disclosed result = disclosed(FILE.get("disclosure"));
    assertTrue(result.ok(), result.code());
    assertNull(result.code());
    return result.record();
  }

  @Test
  void theVerifiedRecordCarriesItsPair() {
    Dispute.VerifiedRecord record = verifiedRecord();
    JsonNode facts = FILE.get("record");
    assertEquals(facts.get("recipient").textValue(), record.recipient());
    assertEquals(facts.get("disclosureRecordHash").textValue(), record.recordHash());
    assertEquals(texts(facts.get("receiptHashes")), record.receiptHashes());
    assertArrayEquals(PublicValue.spkiDer(facts.at("/pair/ed25519Spki").textValue()), record.ed25519Spki());
    assertArrayEquals(PublicValue.spkiDer(facts.at("/pair/mlDsa87Spki").textValue()), record.mlDsa87Spki());

    ObjectNode unsigned = FILE.get("disclosure").deepCopy();
    unsigned.remove("pqCoseHex");
    Dispute.Disclosed refused = disclosed(unsigned);
    assertFalse(refused.ok());
    assertNull(refused.record());
    Dispute.Verdict verdict =
        Dispute.verifyDisclosure(unsigned, FILE.get("opening"), FILE.get("policy"), pins(), FILE.get("heldReceiptHashes"));
    assertEquals(verdict.code(), refused.code());
  }

  private static Sealed.Opened open(Dispute.VerifiedRecord record, byte[] key, JsonNode sealed) {
    return Sealed.open(record, FILE.get("policy"), FILE.at("/recipient/kemStatementHash").textValue(), key, sealed);
  }

  private static List<String> hexList(List<byte[]> items) {
    List<String> out = new ArrayList<>();
    items.forEach(item -> out.add(HEX.formatHex(item)));
    return out;
  }

  @Test
  void sealedCasesCompare() {
    Dispute.VerifiedRecord record = verifiedRecord();
    byte[] key = recipientKey();
    int compared = 0;
    for (JsonNode row : FILE.get("cases")) {
      String id = row.get("id").textValue();
      JsonNode expected = row.get("expected");
      Sealed.Opened result = open(record, key, row.get("sealed"));
      if ("opened".equals(expected.get("verdict").textValue())) {
        assertEquals(2, record.receiptHashes().size(), id);
        assertEquals(2, row.get("sealed").size(), id);
        assertTrue(result.ok(), id + ": " + result.code());
        assertNull(result.code(), id);
        assertEquals(record.receiptHashes(), result.receiptHashes(), id);
        assertEquals(texts(expected.get("plaintexts")), hexList(result.plaintexts()), id);
      } else {
        assertEquals("refused", expected.get("verdict").textValue(), id);
        assertFalse(result.ok(), id);
        assertEquals(expected.get("code").textValue(), result.code(), id);
        assertTrue(result.plaintexts().isEmpty(), id);
      }
      compared++;
    }
    assertEquals(8, compared);
  }

  @Test
  void eachObjectIsMatchedToTheReceiptItNames() {
    Dispute.VerifiedRecord record = verifiedRecord();
    byte[] key = recipientKey();
    JsonNode positive = FILE.get("cases").get(0);
    JsonNode first = positive.get("sealed").get(0);
    JsonNode second = positive.get("sealed").get(1);
    List<String> plaintexts = texts(positive.at("/expected/plaintexts"));

    ArrayNode swapped = JsonNodeFactory.instance.arrayNode().add(second).add(first);
    Sealed.Opened reordered = open(record, key, swapped);
    assertTrue(reordered.ok(), reordered.code());
    assertEquals(record.receiptHashes(), reordered.receiptHashes());
    assertEquals(plaintexts, hexList(reordered.plaintexts()));

    assertEquals("disclosure-receipt-set", open(record, key, JsonNodeFactory.instance.arrayNode().add(first)).code());
    assertEquals("disclosure-receipt-set", open(record, key, JsonNodeFactory.instance.arrayNode().add(first).add(first)).code());
    assertEquals("disclosure-receipt-set", open(record, key, JsonNodeFactory.instance.arrayNode()).code());
    assertEquals("disclosure-encoding", open(record, key, JsonNodeFactory.instance.objectNode()).code());
  }

  @Test
  void anotherKeyDoesNotOpen() {
    Dispute.VerifiedRecord record = verifiedRecord();
    JsonNode sealed = FILE.get("cases").get(0).get("sealed");
    byte[] direct = sha256(FILE.at("/recipient/seedLabel").textValue().getBytes(StandardCharsets.UTF_8));
    assertEquals("disclosure-open-failed", open(record, direct, sealed).code());
    assertEquals("disclosure-open-failed", open(record, new byte[31], sealed).code());
    Sealed.Opened wrongStatement = Sealed.open(record, FILE.get("policy"), "00".repeat(32), recipientKey(), sealed);
    assertEquals("disclosure-statement-hash", wrongStatement.code());
  }
  private static byte[] concat(byte[]... parts) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (byte[] part : parts) {
      out.writeBytes(part);
    }
    return out.toByteArray();
  }

  private static byte[] sign1(byte[] protectedBytes, byte[] payload, byte[] signature) {
    return concat(
        new byte[] {(byte) 0x84},
        Cbor.encode(new Cbor.Bytes(protectedBytes)),
        new byte[] {(byte) 0xa0},
        Cbor.encode(new Cbor.Bytes(payload)),
        Cbor.encode(new Cbor.Bytes(signature)));
  }

  /** A hybrid envelope over {@code payload}, signed by the recipient's Ed25519 and ML-DSA-87 keys. */
  private static JsonNode envelopeByTheRecipient(byte[] payload) throws Exception {
    byte[] cty = Cbor.encode(Sealed.CTY_SEALED_DISCLOSURE);
    Ed25519PrivateKeyParameters ed =
        new Ed25519PrivateKeyParameters(HEX.parseHex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"), 0);
    MLDSAPrivateKeyParameters pq = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, HEX.parseHex("02".repeat(32)));
    byte[] edDer = concat(PublicValue.ED25519_PREFIX, ed.generatePublicKey().getEncoded());
    byte[] pqDer = concat(PublicValue.MLDSA87_PREFIX, pq.getPublicKeyParameters().getEncoded());
    assertArrayEquals(PublicValue.spkiDer(FILE.at("/keys/recipient/ed25519Spki").textValue()), edDer);
    assertArrayEquals(PublicValue.spkiDer(FILE.at("/keys/recipient/mlDsa87Spki").textValue()), pqDer);

    byte[] classicProtected = concat(
        new byte[] {(byte) 0xa3}, Cbor.encode(1L), Cbor.encode(-19L), Cbor.encode(3L), cty,
        Cbor.encode(4L), Cbor.encode(new Cbor.Bytes(Cose.kidOf(edDer))));
    Ed25519Signer classicSigner = new Ed25519Signer();
    classicSigner.init(true, ed);
    byte[] tbs = Cose.sigStructure(classicProtected, payload);
    classicSigner.update(tbs, 0, tbs.length);
    byte[] classic = sign1(classicProtected, payload, classicSigner.generateSignature());

    byte[] binding = Cbor.encode(
        List.of(1L, List.of(-19L, -50L), new Cbor.Bytes(MessageDigest.getInstance("SHA-384").digest(classic))));
    byte[] pqProtected = concat(
        new byte[] {(byte) 0xa4}, Cbor.encode(1L), Cbor.encode(-50L), Cbor.encode(3L), cty,
        Cbor.encode(4L), Cbor.encode(new Cbor.Bytes(Cose.kidOf(pqDer))), Cbor.encode("cedulon-pair"), binding);
    MLDSASigner pqSigner = new MLDSASigner();
    pqSigner.init(true, pq);
    tbs = Cose.sigStructure(pqProtected, payload);
    pqSigner.update(tbs, 0, tbs.length);
    byte[] pqHalf = sign1(pqProtected, payload, pqSigner.generateSignature());

    ObjectNode envelope = JsonNodeFactory.instance.objectNode();
    envelope.put("hybrid", 1);
    envelope.putObject("receipt").put("coseHex", HEX.formatHex(classic));
    envelope.put("pqCoseHex", HEX.formatHex(pqHalf));
    return envelope;
  }

  @Test
  void anEnvelopeByAnotherConfiguredPairIsRefused() throws Exception {
    Dispute.VerifiedRecord record = verifiedRecord();
    JsonNode sealed = FILE.get("cases").get(0).get("sealed");
    byte[] payload = Cose.parseSign1(Cose.hexBytes(sealed.get(1).at("/receipt/coseHex"))).payload();
    ObjectNode policy = FILE.get("policy").deepCopy();
    ObjectNode other = ((ArrayNode) policy.get("receiptPairs")).addObject();
    other.put("ed25519Spki", FILE.at("/keys/recipient/ed25519Spki").textValue());
    other.put("mlDsa87Spki", FILE.at("/keys/recipient/mlDsa87Spki").textValue());
    ArrayNode objects = JsonNodeFactory.instance.arrayNode().add(sealed.get(0)).add(envelopeByTheRecipient(payload));
    String statement = FILE.at("/recipient/kemStatementHash").textValue();
    Sealed.Opened result = Sealed.open(record, policy, statement, recipientKey(), objects);
    assertEquals("disclosure-envelope-unsigned", result.code());
    assertTrue(Sealed.open(record, policy, statement, recipientKey(), sealed).ok());
  }

  @Test
  void anEnvelopeWithAnotherMemberIsRefused() {
    Dispute.VerifiedRecord record = verifiedRecord();
    JsonNode sealed = FILE.get("cases").get(0).get("sealed");
    for (String name : List.of("extra", "coseHex", "checkpoint")) {
      ObjectNode first = sealed.get(0).deepCopy();
      first.put(name, "unknown");
      Sealed.Opened result = open(record, recipientKey(), JsonNodeFactory.instance.arrayNode().add(first).add(sealed.get(1)));
      assertEquals("disclosure-envelope-unsigned", result.code(), name);
      assertTrue(result.plaintexts().isEmpty(), name);
    }
  }

  /** The smallest pad that, with its own head, brings {@code unpadded} octets to a multiple of 1024. */
  private static int padLength(int unpadded) {
    for (int pad = 0; ; pad++) {
      int head = pad < 24 ? 1 : pad < 0x100 ? 2 : 3;
      if ((unpadded + head + pad) % 1024 == 0) {
        return pad;
      }
    }
  }

  /** The plaintext {-71011: [presentation, pqHalf], -71012: pad} with the smallest pad. */
  private static byte[] paddedPlaintext(byte[] presentation, byte[] pqHalf) {
    byte[] unpadded = concat(
        new byte[] {(byte) 0xa2}, Cbor.encode(-71011L), new byte[] {(byte) 0x82},
        Cbor.encode(new Cbor.Bytes(presentation)), Cbor.encode(new Cbor.Bytes(pqHalf)), Cbor.encode(-71012L));
    return concat(unpadded, Cbor.encode(new Cbor.Bytes(new byte[padLength(unpadded.length)])));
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

  /**
   * {@code plaintext} sealed under the protected header of {@code object}, in an envelope signed again
   * by the issuer's pair from the seeds the file names: RFC 8032 section 7.1 test 1 for Ed25519, 0x01
   * repeated for ML-DSA-87.
   */
  private static JsonNode resealed(JsonNode object, byte[] plaintext) throws Exception {
    Ed25519PrivateKeyParameters ed =
        new Ed25519PrivateKeyParameters(HEX.parseHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), 0);
    MLDSAPrivateKeyParameters pq = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, HEX.parseHex("01".repeat(32)));
    assertArrayEquals(
        PublicValue.spkiDer(FILE.at("/keys/issuer/ed25519Spki").textValue()),
        concat(PublicValue.ED25519_PREFIX, ed.generatePublicKey().getEncoded()));
    assertArrayEquals(
        PublicValue.spkiDer(FILE.at("/keys/issuer/mlDsa87Spki").textValue()),
        concat(PublicValue.MLDSA87_PREFIX, pq.getPublicKeyParameters().getEncoded()));

    byte[] classicOctets = HEX.parseHex(object.at("/receipt/coseHex").textValue());
    byte[] pqOctets = HEX.parseHex(object.get("pqCoseHex").textValue());
    Cose.Sign1 classic = Cose.parseSign1(classicOctets);
    Cose.Sign1 pqHalf = Cose.parseSign1(pqOctets);
    assertArrayEquals(classicOctets, sign1(classic.protectedBytes(), classic.payload(), classic.signature()));
    assertArrayEquals(pqOctets, sign1(pqHalf.protectedBytes(), pqHalf.payload(), pqHalf.signature()));
    byte[] protectedBytes = ((Cbor.Bytes) ((List<?>) Cbor.decode(classic.payload())).get(0)).value();

    HPKE hpke = Sealed.hpke();
    HPKEContextWithEncapsulation sender =
        hpke.setupBaseS(hpke.deserializePublicKey(hex(FILE.at("/recipient/publicKey"))), new byte[0]);
    byte[] aad = Cbor.encode(
        List.of("Encrypt0", new Cbor.Bytes(protectedBytes), new Cbor.Bytes(hex(FILE.at("/record/disclosureRecordHash")))));
    byte[] ciphertext = sender.seal(aad, plaintext);
    byte[] payload = concat(
        new byte[] {(byte) 0x83}, Cbor.encode(new Cbor.Bytes(protectedBytes)),
        new byte[] {(byte) 0xa1}, Cbor.encode(-4L), Cbor.encode(new Cbor.Bytes(sender.getEncapsulation())),
        Cbor.encode(new Cbor.Bytes(ciphertext)));

    Ed25519Signer classicSigner = new Ed25519Signer();
    classicSigner.init(true, ed);
    byte[] tbs = Cose.sigStructure(classic.protectedBytes(), payload);
    classicSigner.update(tbs, 0, tbs.length);
    byte[] newClassic = sign1(classic.protectedBytes(), payload, classicSigner.generateSignature());

    // The ML-DSA-87 half binds the classic half by its SHA-384.
    MessageDigest sha384 = MessageDigest.getInstance("SHA-384");
    byte[] pqProtected = replaceOnce(pqHalf.protectedBytes(), sha384.digest(classicOctets), sha384.digest(newClassic));
    MLDSASigner pqSigner = new MLDSASigner();
    pqSigner.init(true, pq);
    tbs = Cose.sigStructure(pqProtected, payload);
    pqSigner.update(tbs, 0, tbs.length);
    ObjectNode envelope = object.deepCopy();
    envelope.putObject("receipt").put("coseHex", HEX.formatHex(newClassic));
    envelope.put("pqCoseHex", HEX.formatHex(sign1(pqProtected, payload, pqSigner.generateSignature())));
    return envelope;
  }

  /**
   * A presentation that is not a key binding token over an issued SD-CWT is {@code missing-kbt}: the
   * issued SD-CWT alone, whose SHA-256 is the named receipt, and a token whose unprotected header is
   * not a map.
   */
  @Test
  void anUnreadablePresentationIsMissingKbt() throws Exception {
    Dispute.VerifiedRecord record = verifiedRecord();
    byte[] key = recipientKey();
    JsonNode positive = FILE.get("cases").get(0);
    JsonNode sealed = positive.get("sealed");
    byte[] plaintext = HEX.parseHex(positive.at("/expected/plaintexts/0").textValue());
    List<?> parts = (List<?>) ((Cbor.CborMap) Cbor.decode(plaintext)).get(-71011L);
    byte[] presentation = ((Cbor.Bytes) parts.get(0)).value();
    byte[] pqHalf = ((Cbor.Bytes) parts.get(1)).value();
    assertArrayEquals(plaintext, paddedPlaintext(presentation, pqHalf));
    Sealed.Opened fresh = open(record, key, JsonNodeFactory.instance.arrayNode().add(resealed(sealed.get(0), plaintext)).add(sealed.get(1)));
    assertTrue(fresh.ok(), "a fresh seal of the first plaintext: " + fresh.code());

    List<?> token = (List<?>) Cbor.decode(presentation);
    List<?> kcwt = (List<?>) ((Cbor.CborMap) Cbor.decode(((Cbor.Bytes) token.get(0)).value())).get(13L);
    byte[] issued = concat(
        new byte[] {(byte) 0x84}, Cbor.encode(kcwt.get(0)), new byte[] {(byte) 0xa0}, Cbor.encode(kcwt.get(2)), Cbor.encode(kcwt.get(3)));
    assertEquals(record.receiptHashes().get(0), HEX.formatHex(sha256(issued)));
    byte[] unprotectedNotAMap = concat(
        new byte[] {(byte) 0x84}, Cbor.encode(token.get(0)), Cbor.encode(0L), Cbor.encode(token.get(2)), Cbor.encode(token.get(3)));
    for (byte[] unreadable : List.of(issued, unprotectedNotAMap)) {
      JsonNode object = resealed(sealed.get(0), paddedPlaintext(unreadable, pqHalf));
      Sealed.Opened result = open(record, key, JsonNodeFactory.instance.arrayNode().add(object).add(sealed.get(1)));
      assertEquals("missing-kbt", result.code());
      assertTrue(result.plaintexts().isEmpty());
    }
  }
}
