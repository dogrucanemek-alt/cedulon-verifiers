/**
 * An independent verifier for Cedulon spend receipts, epoch checkpoints and hybrid-signed spend
 * receipts, written from the posted IETF drafts draft-dogru-cedulon-core-08,
 * draft-dogru-cedulon-checkpoint-02 and draft-dogru-cedulon-pq-hybrid-01. It has no runtime
 * dependency on the reference implementation.
 *
 * <pre>{@code
 * JsonNode presented = Verifier.jsonMapper().readTree(receiptBytes);
 * Verifier.Result result = Verifier.verifyReceipt(presented, issuerPinPem);
 * if (!result.ok()) {
 *   System.out.println("refused: " + result.reason());
 * }
 * }</pre>
 *
 * <p>{@link Verifier#verifyCheckpoint} checks an epoch checkpoint the same way, and {@link
 * Hybrid#verifyHybridReceipt} checks hybrid receipt evidence against the configured {@link
 * Hybrid.Pair} values; a refused result carries a code and a detail naming the refusal.
 *
 * <p>Parse the presented file with {@link Verifier#jsonMapper()}. Before parsing, apply the file
 * rules of pq-hybrid-01: one JSON text, at most 262144 bytes, UTF-8 without a byte order mark, and
 * values nested at most 64 levels deep. Treat a file that does not parse as refused.
 */
package io.github.dogrucanemek_alt.cedulon;
