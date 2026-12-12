// Generates hybrid-v1.json: hybrid receipt evidence (draft-dogru-cedulon-pq-hybrid-01)
// with the verdict of the published reference (@cedulon/receipts@0.21.1,
// verifyHybridReceipt under a policy of one receipt pair). ML-DSA-87 keys come
// from fixed seeds; ML-DSA signing is hedged, so regenerating changes the PQ
// signature bytes but not the verdicts.
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";

import { createHybridPolicy, decodeCbor, pemPqSigner, pemSigner } from "@cedulon/cose";
import { signHybridReceipt, verifyHybridReceipt } from "@cedulon/receipts";
import { ISSUER, OTHER, cborMap, enc, hex, raw, resolveRaw, writeVectors } from "./lib.mjs";

const ED_PKCS8 = "302e020100300506032b657004220420";
const MLDSA87_SEED_PKCS8 = "3034020100300b0609608648016503040313042280" + "20";
function mldsaFromSeed(seedHex) {
  const privateKey = createPrivateKey({ key: Buffer.from(MLDSA87_SEED_PKCS8 + seedHex, "hex"), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ type: "spki", format: "der" });
  return {
    privateKey,
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    kid: createHash("sha256").update(spki).digest().subarray(0, 8),
  };
}
const PQ = mldsaFromSeed("01".repeat(32));
const PQ_OTHER = mldsaFromSeed("02".repeat(32));
const issuerPem = createPrivateKey({ key: Buffer.from(ED_PKCS8 + "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex"), format: "der", type: "pkcs8" })
  .export({ type: "pkcs8", format: "pem" }).toString();

const CTY = "application/cedulon-receipt+cbor";
const POLICY_CONFIG = {
  mode: "hybrid",
  issuerId: "vectors",
  receiptPairs: [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem }],
  checkpointPairs: [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem }],
};
const created = createHybridPolicy(POLICY_CONFIG);
if (!created.ok) throw new Error(`policy: ${JSON.stringify(created)}`);
const policy = created.policy;

const BASE = {
  payer: "payer-1", payee: "payee-1", amount: "1", currency: "USD",
  policyHash: createHash("sha256").update("cedulon/appendix-policy").digest("hex"),
  manifestHash: null, noManifest: true, x402PaymentRef: "ref-1", timestampMs: 1700000000000,
  nonce: "n100000000000000", prevReceiptHash: null, outcome: "settled",
};
const honest = signHybridReceipt(BASE, pemSigner(issuerPem, ISSUER.publicKeyPem), pemPqSigner(PQ.privateKeyPem, PQ.publicKeyPem));
const classicBytes = Buffer.from(honest.receipt.coseHex, "hex");
const [classicProtected, , classicPayload] = decodeCbor(classicBytes);

/** A PQ half built byte by byte: any header, payload and pair digest, signed under a chosen ML-DSA key. */
function pqHalf({ key = PQ, alg = -50, pair = [1, [-19, -50], createHash("sha384").update(classicBytes).digest()], payload = classicPayload, extra = [], dropPair = false } = {}) {
  const entries = [[1, alg], [3, CTY], [4, new Uint8Array(key.kid)], ...(dropPair ? [] : [["cedulon-pair", pair.map((v) => (Buffer.isBuffer(v) ? new Uint8Array(v) : v))]]), ...extra];
  const protectedBytes = enc(cborMap(entries));
  const toBeSigned = enc(["Signature1", new Uint8Array(protectedBytes), new Uint8Array(0), new Uint8Array(payload)]);
  const signature = sign(null, toBeSigned, key.privateKey);
  return hex(enc([new Uint8Array(protectedBytes), cborMap([]), new Uint8Array(payload), new Uint8Array(signature)]));
}

const cases = [];
/** One case. `receiptPairs`, when given, replaces the file's policy for this case only. */
function add(id, note, evidence, receiptPairs) {
  let ok;
  let threw = false;
  try {
    let p = policy;
    if (receiptPairs) {
      const c = createHybridPolicy({ ...POLICY_CONFIG, receiptPairs });
      p = c.ok ? c.policy : null;
    }
    ok = p !== null && verifyHybridReceipt(resolveRaw(evidence), p).ok === true;
  } catch {
    ok = false;
    threw = true;
  }
  cases.push({ id, note, evidence, ...(receiptPairs ? { policy: { receiptPairs } } : {}), reference: { ok, ...(threw ? { threw: true } : {}) } });
}
const wrap = (over = {}) => ({ hybrid: 1, receipt: { ...honest.receipt }, pqCoseHex: honest.pqCoseHex, ...over });

add("honest", "both halves under the configured pair", wrap());
add("honest-rebuilt-pq", "the PQ half rebuilt here byte by byte", wrap({ pqCoseHex: pqHalf() }));
add("pq-absent", "no pqCoseHex", (() => { const w = wrap(); delete w.pqCoseHex; return w; })());
add("pq-empty", "pqCoseHex is the empty string", wrap({ pqCoseHex: "" }));
add("pq-null", "pqCoseHex is null", wrap({ pqCoseHex: null }));
add("wrapper-version-2", "hybrid is 2", wrap({ hybrid: 2 }));
add("wrapper-version-text", "hybrid is the string 1", wrap({ hybrid: "1" }));
add("wrapper-extra-member", "a fourth member", wrap({ note: "beside" }));
add("wrapper-role-checkpoint", "the checkpoint member in place of receipt", (() => { const w = wrap(); w.checkpoint = w.receipt; delete w.receipt; return w; })());
add("legacy-object", "a classic receipt without the wrapper", { ...honest.receipt });
add("pq-bit-flip", "the last PQ signature bit flipped", wrap({ pqCoseHex: honest.pqCoseHex.slice(0, -2) + (parseInt(honest.pqCoseHex.slice(-2), 16) ^ 1).toString(16).padStart(2, "0") }));
add("pq-other-key", "the PQ half signed under an ML-DSA key the policy does not hold", wrap({ pqCoseHex: pqHalf({ key: PQ_OTHER }) }));
add("pq-alg-49", "PQ algorithm -49", wrap({ pqCoseHex: pqHalf({ alg: -49 }) }));
add("pq-pair-missing", "no cedulon-pair label", wrap({ pqCoseHex: pqHalf({ dropPair: true }) }));
add("pq-pair-digest-wrong", "cedulon-pair digest over other bytes", wrap({ pqCoseHex: pqHalf({ pair: [1, [-19, -50], createHash("sha384").update("other").digest()] }) }));
add("pq-pair-order", "cedulon-pair algorithms in the other order", wrap({ pqCoseHex: pqHalf({ pair: [1, [-50, -19], createHash("sha384").update(classicBytes).digest()] }) }));
add("pq-pair-version-2", "cedulon-pair version 2", wrap({ pqCoseHex: pqHalf({ pair: [2, [-19, -50], createHash("sha384").update(classicBytes).digest()] }) }));
add("pq-extra-label", "an extra protected label on the PQ half", wrap({ pqCoseHex: pqHalf({ extra: [[16, 61]] }) }));
add("pq-bstr-label", "a byte-string key in the PQ protected header", wrap({ pqCoseHex: pqHalf({ extra: [[new Uint8Array([0]), 1]] }) }));
add("pq-array-label", "an array key in the PQ protected header", wrap({ pqCoseHex: pqHalf({ extra: [[[1], 1]] }) }));
add("pq-crit-alg", "crit naming alg on the PQ half", wrap({ pqCoseHex: pqHalf({ extra: [[2, [1]]] }) }));
add("pq-crit-pair", "crit naming cedulon-pair", wrap({ pqCoseHex: pqHalf({ extra: [[2, ["cedulon-pair"]]] }) }));
add("pq-payload-differs", "the PQ payload differs from the classic payload", wrap({ pqCoseHex: pqHalf({ payload: enc(cborMap([[-70001, "x"]])) }) }));
add("claims-differ", "the presented amount differs from the signed one", wrap({ receipt: { ...honest.receipt, claims: { ...BASE, amount: "2" } } }));
add("classic-hex-upper", "classic coseHex in uppercase", wrap({ receipt: { ...honest.receipt, coseHex: honest.receipt.coseHex.toUpperCase() } }));
add("pq-hex-upper", "pqCoseHex in uppercase", wrap({ pqCoseHex: honest.pqCoseHex.toUpperCase() }));
add("encoding-json", "receipt encoding json", wrap({ receipt: { ...honest.receipt, encoding: "json" } }));
add("carried-key-other", "the carried classic PEM is another key", wrap({ receipt: { ...honest.receipt, publicKeyPem: OTHER.publicKeyPem } }));

// A number is the IEEE-754 binary64 value of its token (pq-hybrid-01).
add("wrapper-version-1-00", "hybrid written 1.00", wrap({ hybrid: raw("1.00") }));
add("wrapper-version-1e0", "hybrid written 1e0", wrap({ hybrid: raw("1e0") }));
add("wrapper-version-10e-1", "hybrid written 10e-1", wrap({ hybrid: raw("10e-1") }));
add("wrapper-version-overflow", "hybrid written 1e400, which is not finite", wrap({ hybrid: raw("1e400") }));
add("claims-timestamp-exponent", "presented timestampMs written 1.7e12", wrap({ receipt: { ...honest.receipt, claims: { ...BASE, timestampMs: raw("1.7e12") } } }));

// The configured ML-DSA public value in other textual forms (pq-hybrid-01: a PUBLIC KEY PEM
// or canonical padded base64; lines of 64 but the last; one longer line; no empty line).
const PQ_BODY = PQ.publicKeyPem.split("\n").filter((l) => l && !l.startsWith("-----")).join("");
const pemOf = (lines, label = "PUBLIC KEY") => `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
const chunk = (s, n) => s.match(new RegExp(`.{1,${n}}`, "g"));
const withPq = (mlDsa87Spki) => [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki }];
add("pin-pq-single-line", "the ML-DSA PEM body on one line", wrap(), withPq(pemOf([PQ_BODY])));
add("pin-pq-lines-76", "the ML-DSA PEM body in lines of 76", wrap(), withPq(pemOf(chunk(PQ_BODY, 76))));
add("pin-pq-empty-line", "an empty line inside the ML-DSA PEM body", wrap(), withPq(pemOf(["", ...chunk(PQ_BODY, 64)])));
add("pin-pq-label-other", "the ML-DSA PEM labelled ML-DSA PUBLIC KEY", wrap(), withPq(pemOf(chunk(PQ_BODY, 64), "ML-DSA PUBLIC KEY")));
add("pin-pq-base64", "the ML-DSA public value as bare padded base64", wrap(), withPq(PQ_BODY));
add("pin-pq-crlf", "the ML-DSA PEM with CRLF line ends", wrap(), withPq(pemOf(chunk(PQ_BODY, 64)).replace(/\n/g, "\r\n")));
add("pin-pq-trailing-cr", "the ML-DSA PEM with a lone CR after the END line", wrap(), withPq(pemOf(chunk(PQ_BODY, 64)).trimEnd() + "\r"));
add("pin-pq-no-final-newline", "the ML-DSA PEM without a newline after the END line", wrap(), withPq(pemOf(chunk(PQ_BODY, 64)).trimEnd()));
add("pin-pq-base64-unpadded", "the ML-DSA public value as base64 without its padding", wrap(), withPq(PQ_BODY.replace(/=+$/, "")));
add("pin-pq-short-last-line-64", "the ML-DSA PEM with a 63-character line before the last", wrap(), withPq(pemOf([...chunk(PQ_BODY.slice(0, 63), 63), ...chunk(PQ_BODY.slice(63), 64)])));

writeVectors(
  new URL("./hybrid-v1.json", import.meta.url),
  {
    format: "cedulon-verifier-vectors/hybrid-receipts/1",
    reference: "@cedulon/receipts@0.21.1 verifyHybridReceipt",
    policy: { receiptPairs: [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem }] },
    keys: { pqOther: PQ_OTHER.publicKeyPem, mlDsaSeeds: "0x01 repeated (pair), 0x02 repeated (other)" },
    cases,
  },
);
console.log(`${cases.length} cases, ${cases.filter((c) => c.reference.ok).length} verify under the reference`);
