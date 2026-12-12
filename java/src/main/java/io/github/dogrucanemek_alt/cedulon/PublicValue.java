package io.github.dogrucanemek_alt.cedulon;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/**
 * A configured public value is a PUBLIC KEY PEM or canonical padded base64 of SPKI DER
 * (draft-dogru-cedulon-pq-hybrid-01). When the PEM body is more than one line, every line but
 * the last is 64 characters and the last is at most 64; a single body line may be longer; an
 * empty body line is refused. Lines may end in CRLF, and the final newline is optional. The text
 * is at most 4096 characters, checked before any decode. A JSON number is the binary64 value of
 * its token.
 */
public final class PublicValue {
  private PublicValue() {}

  private static final String BEGIN = "-----BEGIN PUBLIC KEY-----";
  private static final String END = "-----END PUBLIC KEY-----";
  private static final int TEXT_MAX = 4096;
  static final byte[] ED25519_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");
  static final byte[] MLDSA87_PREFIX =
      HexFormat.of().parseHex("30820a32300b060960864801650304031303820a2100");

  private static byte[] canonicalBase64(String text) {
    try {
      byte[] der = Base64.getDecoder().decode(text);
      return Base64.getEncoder().encodeToString(der).equals(text) ? der : null;
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  /** The SPKI DER a public value carries, or null. */
  public static byte[] spkiDer(String text) {
    if (text == null || text.isEmpty() || text.length() > TEXT_MAX) {
      return null;
    }
    if (!text.startsWith("-----BEGIN ")) {
      return canonicalBase64(text);
    }
    List<String> lines = new ArrayList<>(Arrays.asList(text.replace("\r\n", "\n").split("\n", -1)));
    if (lines.get(lines.size() - 1).isEmpty()) {
      lines.remove(lines.size() - 1);
    }
    if (lines.size() < 3 || !lines.get(0).equals(BEGIN) || !lines.get(lines.size() - 1).equals(END)) {
      return null;
    }
    List<String> body = lines.subList(1, lines.size() - 1);
    for (int i = 0; i < body.size(); i++) {
      String l = body.get(i);
      if (l.isEmpty()) {
        return null;
      }
      if (body.size() > 1 && ((i < body.size() - 1 && l.length() != 64) || l.length() > 64)) {
        return null;
      }
    }
    return canonicalBase64(String.join("", body));
  }

  /** Whether DER is the canonical Ed25519 (44 octets) or ML-DSA-87 (2614 octets) SPKI. */
  static boolean canonicalSpki(byte[] der, boolean mldsa) {
    byte[] prefix = mldsa ? MLDSA87_PREFIX : ED25519_PREFIX;
    int length = mldsa ? 2614 : 44;
    return der != null
        && der.length == length
        && Arrays.equals(der, 0, prefix.length, prefix, 0, prefix.length);
  }

  /** Whether a JSON number has the binary64 value of a decoded integer; a non-finite value is refused. */
  public static boolean sameNumber(JsonNode presented, long decoded) {
    if (presented == null || !presented.isNumber()) {
      return false;
    }
    double f = presented.doubleValue();
    return Double.isFinite(f) && f == (double) decoded;
  }
}
