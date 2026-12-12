package io.github.dogrucanemek_alt.cedulon;

import com.fasterxml.jackson.databind.JsonNode;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** Untagged COSE_Sign1 with an empty unprotected header, as the drafts profile it. */
public final class Cose {
  private Cose() {}

  public static final String CTY_RECEIPT = "application/cedulon-receipt+cbor";
  public static final String CTY_CHECKPOINT = "application/cedulon-checkpoint+cbor";

  /** A parsed COSE_Sign1. */
  public record Sign1(byte[] protectedBytes, Cbor.CborMap header, byte[] payload, byte[] signature) {}

  static byte[] digest(String algorithm, byte[] data) {
    try {
      return MessageDigest.getInstance(algorithm).digest(data);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(algorithm, e);
    }
  }

  /** Reads the lowercase hex an object travels as. */
  public static byte[] hexBytes(JsonNode v) throws Refusal {
    if (v == null || !v.isTextual()) {
      throw new Refusal("hex-not-hex");
    }
    String s = v.textValue();
    if (s.length() % 2 == 1) {
      throw new Refusal("hex-odd");
    }
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
        continue;
      }
      throw new Refusal(c >= 'A' && c <= 'F' ? "hex-not-lowercase" : "hex-not-hex");
    }
    return HexFormat.of().parseHex(s);
  }

  /** Decodes the COSE_Sign1 structure without judging the protected header's contents. */
  public static Sign1 parseSign1(byte[] octets) throws Refusal {
    if (!(Cbor.decode(octets) instanceof List<?> arr)) {
      throw new Refusal("cbor-not-array");
    }
    if (arr.size() != 4) {
      throw new Refusal("cose-sign1-length");
    }
    if (!(arr.get(0) instanceof Cbor.Bytes p)
        || !(arr.get(2) instanceof Cbor.Bytes payload)
        || !(arr.get(3) instanceof Cbor.Bytes sig)) {
      throw new Refusal("cose-sign1-types");
    }
    if (!(arr.get(1) instanceof Cbor.CborMap u) || !u.pairs().isEmpty()) {
      throw new Refusal("cose-sign1-unprotected");
    }
    if (!(Cbor.decode(p.value()) instanceof Cbor.CborMap header)) {
      throw new Refusal("cose-protected-header");
    }
    return new Sign1(p.value(), header, payload.value(), sig.value());
  }

  /** A crit list, when present, is a non-empty list of distinct labels 1, 3 or 4, each present. */
  public static boolean critOk(Cbor.CborMap h) {
    if (!h.has(2L)) {
      return true;
    }
    if (!(h.get(2L) instanceof List<?> list) || list.isEmpty()) {
      return false;
    }
    for (int i = 0; i < list.size(); i++) {
      Object e = list.get(i);
      if (!(e instanceof Long label) || (label != 1 && label != 3 && label != 4)) {
        return false;
      }
      if (list.subList(0, i).contains(label) || !h.has(label)) {
        return false;
      }
    }
    return true;
  }

  /** parseSign1 plus the classic profile header: alg -19, a text content type, a byte-string kid, a valid crit. */
  public static Sign1 parseClassic(byte[] octets) throws Refusal {
    Sign1 msg = parseSign1(octets);
    Cbor.CborMap h = msg.header();
    boolean ok = Long.valueOf(-19).equals(h.get(1L))
        && h.get(3L) instanceof String
        && h.get(4L) instanceof Cbor.Bytes
        && critOk(h);
    if (!ok) {
      throw new Refusal("cose-protected-header");
    }
    return msg;
  }

  /** An Ed25519 key and its SPKI DER from a public value, or null. */
  public static Object[] ed25519Key(String text) {
    byte[] der = PublicValue.spkiDer(text);
    if (!PublicValue.canonicalSpki(der, false)) {
      return null;
    }
    try {
      return new Object[] {new Ed25519PublicKeyParameters(der, 12), der};
    } catch (IllegalArgumentException e) {
      // A canonical envelope whose 32 octets are not a valid Ed25519 point.
      return null;
    }
  }

  /** The kid of a key: the first eight octets of SHA-256 over its SPKI DER. */
  public static byte[] kidOf(byte[] der) {
    return Arrays.copyOf(digest("SHA-256", der), 8);
  }

  /** The COSE Sig_structure for Signature1 with empty external data. */
  public static byte[] sigStructure(byte[] protectedBytes, byte[] payload) {
    return Cbor.encode(List.of("Signature1", new Cbor.Bytes(protectedBytes), new Cbor.Bytes(new byte[0]),
        new Cbor.Bytes(payload)));
  }

  /** Ed25519 over the Sig_structure. */
  public static boolean ed25519Ok(Ed25519PublicKeyParameters key, Sign1 msg) {
    if (msg.signature().length != 64) {
      return false;
    }
    try {
      Ed25519Signer s = new Ed25519Signer();
      s.init(false, key);
      byte[] tbs = sigStructure(msg.protectedBytes(), msg.payload());
      s.update(tbs, 0, tbs.length);
      return s.verifySignature(msg.signature());
    } catch (RuntimeException e) {
      return false;
    }
  }

  /** Checks the content type, the kid against the pin, and the Ed25519 signature. */
  public static boolean verifySign1(Sign1 msg, String pinPem, String contentType) {
    if (!contentType.equals(msg.header().get(3L))) {
      return false;
    }
    Object[] key = ed25519Key(pinPem);
    if (key == null) {
      return false;
    }
    if (!(msg.header().get(4L) instanceof Cbor.Bytes kid) || !Arrays.equals(kid.value(), kidOf((byte[]) key[1]))) {
      return false;
    }
    return ed25519Ok((Ed25519PublicKeyParameters) key[0], msg);
  }

  /** SHA-256 of the untagged COSE_Sign1 octets, lowercase hex. */
  public static String objectHash(byte[] octets) {
    return HexFormat.of().formatHex(digest("SHA-256", octets));
  }
}
