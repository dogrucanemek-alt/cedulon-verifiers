package io.github.dogrucanemek_alt.cedulon;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Map;

/**
 * Verifies Cedulon spend receipts and epoch checkpoints, written from the IETF drafts
 * draft-dogru-cedulon-core and draft-dogru-cedulon-checkpoint. Hybrid evidence is in {@link Hybrid}.
 */
public final class Verifier {
  private Verifier() {}

  /**
   * A verdict and, when it is a refusal, its name.
   *
   * @param ok whether the object verifies
   * @param reason the refusal's name, or empty when the object verifies
   * @param claims the decoded signed claims, or empty when the object is refused
   * @param hash SHA-256 of the untagged COSE_Sign1 octets in lowercase hex, or empty when the object is refused
   */
  public record Result(boolean ok, String reason, Map<String, Object> claims, String hash) {
    static Result refused(String reason) {
      return new Result(false, reason, Map.of(), "");
    }
  }

  private static Result verify(JsonNode presented, String pinPem, String contentType, boolean receipt) {
    if (presented == null || !presented.isObject()) {
      return Result.refused("presented-object-malformed");
    }
    if (receipt) {
      JsonNode encoding = presented.get("encoding");
      if (encoding == null || !encoding.isTextual() || !encoding.textValue().equals("cose")) {
        return Result.refused("receipt-not-cose");
      }
    }
    try {
      byte[] octets = Cose.hexBytes(presented.get("coseHex"));
      Cose.Sign1 msg = Cose.parseClassic(octets);
      if (!Cose.verifySign1(msg, pinPem, contentType)) {
        return Result.refused("signature");
      }
      Map<String, Object> claims =
          receipt ? Claims.decodeReceiptClaims(msg.payload()) : Claims.decodeCheckpointClaims(msg.payload());
      if (!Claims.sameClaims(presented.get("claims"), claims)) {
        return Result.refused("claims-differ");
      }
      return new Result(true, "", claims, Cose.objectHash(octets));
    } catch (Refusal r) {
      return Result.refused(r.getMessage());
    }
  }

  /**
   * Verifies a presented Spend Receipt (a JSON object) under the pinned issuer key.
   *
   * @param presented the presented receipt, parsed with {@link #jsonMapper()}
   * @param pinPem the pinned issuer public key, as a PUBLIC KEY PEM
   * @return the verdict
   */
  public static Result verifyReceipt(JsonNode presented, String pinPem) {
    return verify(presented, pinPem, Cose.CTY_RECEIPT, true);
  }

  /**
   * Verifies a presented epoch checkpoint under the pinned issuer key. It does not read {@code encoding}.
   *
   * @param presented the presented checkpoint, parsed with {@link #jsonMapper()}
   * @param pinPem the pinned issuer public key, as a PUBLIC KEY PEM
   * @return the verdict
   */
  public static Result verifyCheckpoint(JsonNode presented, String pinPem) {
    return verify(presented, pinPem, Cose.CTY_CHECKPOINT, false);
  }

  /** The largest presented file the drafts admit, in bytes. */
  public static final int MAX_FILE_BYTES = 262144;

  /**
   * An {@link ObjectMapper} for reading a presented file. Jackson's defaults stop a number at 1000
   * digits and a member name at 50000 characters or bytes, depending on the input, but a file the
   * drafts admit can hold longer ones (for example {@code 1.000...0} for the wrapper version); this
   * mapper admits any number or name such a file can hold. It refuses anything but whitespace after
   * the first JSON value. It does not apply the other file rules (size, encoding, depth): apply
   * them to the bytes before parsing. A file this mapper cannot parse is refused.
   *
   * @return a new mapper
   */
  public static ObjectMapper jsonMapper() {
    StreamReadConstraints limits = StreamReadConstraints.builder()
        .maxNumberLength(MAX_FILE_BYTES)
        .maxNameLength(MAX_FILE_BYTES)
        .build();
    return new ObjectMapper(JsonFactory.builder().streamReadConstraints(limits).build())
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
  }
}
