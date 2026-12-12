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
function pqHalf({ key = PQ, alg = -50, cty = CTY, classic = classicBytes, pair = [1, [-19, -50], createHash("sha384").update(classic).digest()], payload = classicPayload, extra = [], dropPair = false, sigMutate = (sig) => sig, unprotected = cborMap([]), mapEntries = (e) => e, outer = (items) => items, post = (bytes) => bytes, context = null } = {}) {
  const entries = [[1, alg], [3, cty], [4, new Uint8Array(key.kid)], ...(dropPair ? [] : [["cedulon-pair", Array.isArray(pair) ? pair.map((v) => (Buffer.isBuffer(v) ? new Uint8Array(v) : v)) : pair]]), ...extra];
  const chosen = mapEntries(entries);
  const protectedBytes = Array.isArray(chosen) ? enc(cborMap(chosen)) : chosen;
  const toBeSigned = enc(["Signature1", new Uint8Array(protectedBytes), new Uint8Array(0), new Uint8Array(payload)]);
  const signature = sigMutate(Buffer.from(sign(null, toBeSigned, context ? { key: key.privateKey, context } : key.privateKey)));
  return hex(post(enc(outer([new Uint8Array(protectedBytes), unprotected, new Uint8Array(payload), new Uint8Array(signature)]))));
}

// The classic half built byte by byte: any claims (or payload bytes), signed under the issuer key,
// with a chosen signature. The claim labels are core-08's.
const LABELS = [
  ["payer", -70001], ["payee", -70002], ["amount", -70003], ["currency", -70004],
  ["policyHash", -70005], ["manifestHash", -70006], ["noManifest", -70007], ["x402PaymentRef", -70008],
  ["timestampMs", -70009], ["nonce", -70010], ["prevReceiptHash", -70011], ["outcome", -70012],
];
function classicHalf({ claims = BASE, payload = enc(cborMap(LABELS.map(([n, l]) => [l, claims[n]]))), sigMutate = (sig) => sig, entries = [[1, -19], [3, CTY], [4, new Uint8Array(ISSUER.kid)]], extra = [], protectedBytes: given = null, outer = (items) => items, post = (bytes) => bytes } = {}) {
  const protectedBytes = given ?? enc(cborMap([...entries, ...extra]));
  const toBeSigned = enc(["Signature1", new Uint8Array(protectedBytes), new Uint8Array(0), new Uint8Array(payload)]);
  const signature = sigMutate(Buffer.from(sign(null, toBeSigned, ISSUER.privateKey)));
  return { bytes: post(enc(outer([new Uint8Array(protectedBytes), cborMap([]), new Uint8Array(payload), new Uint8Array(signature)]))), payload };
}
/** Hybrid evidence with both halves rebuilt here; the PQ half binds the rebuilt classic bytes. */
function rebuilt({ claims = BASE, presented = claims, classic = {}, pq = {}, receipt = {} } = {}) {
  const c = classicHalf({ claims, ...classic });
  const r = { claims: presented, signature: "", publicKeyPem: ISSUER.publicKeyPem, encoding: "cose", coseHex: hex(c.bytes), ...receipt };
  return { hybrid: 1, receipt: r, pqCoseHex: pqHalf({ classic: c.bytes, payload: c.payload, ...pq }) };
}
const omit = (o, name) => { const { [name]: _, ...rest } = o; return rest; };

const cases = [];
/** One case. `receiptPairs`, when given, replaces the file's policy for this case only. */
function add(id, note, evidence, receiptPairs) {
  let reference;
  try {
    let p = policy;
    let refused = null;
    if (receiptPairs !== undefined) {
      const c = createHybridPolicy({ ...POLICY_CONFIG, receiptPairs });
      if (c.ok) p = c.policy;
      else refused = { ok: false, step: "policy", code: c.code, detail: c.detail };
    }
    if (refused) reference = refused;
    else {
      const r = verifyHybridReceipt(resolveRaw(evidence), p);
      reference = r.ok === true ? { ok: true } : { ok: false, code: r.code, detail: r.detail };
    }
  } catch {
    reference = { ok: false, threw: true };
  }
  cases.push({ id, note, evidence, ...(receiptPairs !== undefined ? { policy: { receiptPairs } } : {}), reference });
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

// The configured list as a whole (pq-hybrid-01, Policy: each role is 1 to 32 entries; pin shape,
// bounds, canonical DER, count and a kid collision are decided before any evidence is read).
const GOOD = { ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem };
const MALFORMED_PQ = { ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: pemOf(chunk(PQ_BODY, 76)) };
const ED_BODY = ISSUER.publicKeyPem.split("\n").filter((l) => l && !l.startsWith("-----")).join("");
const MALFORMED_ED = { ed25519Spki: pemOf(["", ED_BODY]), mlDsa87Spki: PQ.publicKeyPem };
// A canonical Ed25519 SPKI whose 32 octets are not a curve point (y above the field prime).
const NOT_A_POINT = Buffer.alloc(44);
Buffer.from("302a300506032b6570032100", "hex").copy(NOT_A_POINT, 0);
NOT_A_POINT.fill(0xff, 12, 43);
NOT_A_POINT[43] = 0x7f;
const POINT_PEM = pemOf([NOT_A_POINT.toString("base64")]);
add("pin-list-malformed-then-valid", "a malformed ML-DSA pin, then the valid pair", wrap(), [MALFORMED_PQ, GOOD]);
add("pin-list-valid-then-malformed", "the valid pair, then a malformed ML-DSA pin", wrap(), [GOOD, MALFORMED_PQ]);
add("pin-list-malformed-ed-then-valid", "a malformed Ed25519 pin, then the valid pair", wrap(), [MALFORMED_ED, GOOD]);
add("pin-list-not-a-point-then-valid", "a canonical Ed25519 SPKI that is not a curve point, then the valid pair", wrap(), [{ ed25519Spki: POINT_PEM, mlDsa87Spki: PQ.publicKeyPem }, GOOD]);
add("pin-list-other-pq-then-valid", "a well-formed pair the evidence does not use, then the valid pair", wrap(), [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ_OTHER.publicKeyPem }, GOOD]);
add("pin-list-duplicate", "the valid pair twice", wrap(), [GOOD, GOOD]);
add("pin-list-empty", "no pairs", wrap(), []);
add("pin-list-32", "32 entries, the valid pair each time", wrap(), Array.from({ length: 32 }, () => GOOD));
add("pin-list-33", "33 entries, the valid pair each time", wrap(), Array.from({ length: 33 }, () => GOOD));
add("pin-entry-extra-member", "a pair with a third member", wrap(), [{ ...GOOD, note: "x" }]);
add("pin-entry-missing-member", "a pair without mlDsa87Spki", wrap(), [{ ed25519Spki: ISSUER.publicKeyPem }]);
add("pin-entry-not-text", "a pair whose ed25519Spki is a number", wrap(), [{ ed25519Spki: 1, mlDsa87Spki: PQ.publicKeyPem }]);
add("pin-entry-ed-in-pq-slot", "the Ed25519 key in the ML-DSA slot", wrap(), [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: ISSUER.publicKeyPem }]);

// The whole pair list, pair integrity, entry shape, pin text and DER, signature lengths and
// verification, and the presented claims of a hybrid receipt.
add("pin-list-valid-then-malformed-ed", "the valid pair, then a malformed Ed25519 pin", wrap(), [GOOD, MALFORMED_ED]);
add("pin-list-valid-then-other-pq", "the valid pair, then a well-formed pair the evidence does not use", wrap(), [GOOD, { ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ_OTHER.publicKeyPem }]);
add("pin-list-null", "the pair list is null", wrap(), null);
add("pin-list-object", "the pair list is an object", wrap(), {});
add("pin-list-null-entry", "a list of one null entry", wrap(), [null]);
add("pin-list-valid-then-null-entry", "the valid pair, then a null entry", wrap(), [GOOD, null]);
add("pin-pair-crossed", "both keys configured, but in two different pairs", wrap(), [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ_OTHER.publicKeyPem }, { ed25519Spki: OTHER.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem }]);
add("pin-pair-crossed-reversed", "the crossed pairs in the other order", wrap(), [{ ed25519Spki: OTHER.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem }, { ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ_OTHER.publicKeyPem }]);
add("pin-pair-shared-ed", "two pairs share the Ed25519 key; the second is the evidence's pair", wrap(), [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ_OTHER.publicKeyPem }, GOOD]);
add("pin-pair-shared-pq", "two pairs share the ML-DSA key; the second is the evidence's pair", wrap(), [{ ed25519Spki: OTHER.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem }, GOOD]);
add("pin-pair-other-ed", "only the Ed25519 key differs from the evidence's", wrap(), [{ ed25519Spki: OTHER.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem }]);
add("pin-pair-neither", "neither key is the evidence's", wrap(), [{ ed25519Spki: OTHER.publicKeyPem, mlDsa87Spki: PQ_OTHER.publicKeyPem }]);
add("pin-same-der-other-text", "the same pair twice, once as base64 and once as PEM", wrap(), [{ ed25519Spki: ED_BODY, mlDsa87Spki: PQ.publicKeyPem }, { ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ_BODY }]);
add("pin-entry-missing-ed", "a pair without ed25519Spki", wrap(), [{ mlDsa87Spki: PQ.publicKeyPem }]);
add("pin-entry-empty-object", "an empty pair object", wrap(), [{}]);
add("pin-entry-text", "a pair entry that is a string", wrap(), ["pair"]);
add("pin-entry-array", "a pair entry that is an array of the two keys", wrap(), [[ISSUER.publicKeyPem, PQ.publicKeyPem]]);
add("pin-entry-pq-null", "mlDsa87Spki is null", wrap(), [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: null }]);
add("pin-entry-ed-null", "ed25519Spki is null", wrap(), [{ ed25519Spki: null, mlDsa87Spki: PQ.publicKeyPem }]);
add("pin-entry-empty-text", "ed25519Spki is the empty string", wrap(), [{ ed25519Spki: "", mlDsa87Spki: PQ.publicKeyPem }]);
add("pin-entry-pq-in-ed-slot", "the ML-DSA key in the Ed25519 slot", wrap(), [{ ed25519Spki: PQ.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem }]);

const ED_DER = Buffer.from(ED_BODY, "base64");
const PQ_DER = Buffer.from(PQ_BODY, "base64");
const b64 = (der) => Buffer.from(der).toString("base64");
const withEd = (ed25519Spki) => [{ ed25519Spki, mlDsa87Spki: PQ.publicKeyPem }];
const pqOid65 = Buffer.from(PQ_DER); pqOid65[16] = 0x12;
const pqUnused = Buffer.from(PQ_DER); pqUnused[21] = 0x01;
add("pin-pq-text-4097", "a 4097-character ML-DSA public value", wrap(), withPq(PQ_BODY + "A".repeat(4097 - PQ_BODY.length)));
add("pin-ed-der-43", "an Ed25519 DER one octet short", wrap(), withEd(b64(ED_DER.subarray(0, 43))));
add("pin-ed-der-45", "an Ed25519 DER one octet long", wrap(), withEd(b64(Buffer.concat([ED_DER, Buffer.from([0])]))));
add("pin-pq-der-2613", "an ML-DSA DER one octet short", wrap(), withPq(b64(PQ_DER.subarray(0, 2613))));
add("pin-pq-der-2615", "an ML-DSA DER one octet long", wrap(), withPq(b64(Buffer.concat([PQ_DER, Buffer.from([0])]))));
add("pin-pq-oid-ml-dsa-65", "the ML-DSA-65 OID in an otherwise ML-DSA-87 envelope", wrap(), withPq(b64(pqOid65)));
add("pin-pq-unused-bits", "a nonzero unused-bits octet", wrap(), withPq(b64(pqUnused)));
add("pin-ed-base64", "the Ed25519 public value as bare padded base64", wrap(), withEd(ED_BODY));
// Two canonical Ed25519 SPKI DERs whose SHA-256 share the first 8 octets: a real kid collision,
// found by a parallel collision search (about 5.8e9 hashes).
const KID_A = Buffer.from("302a300506032b6570032100fb1616d228810a7c000000000000000000000000000000000000000000000000", "hex");
const KID_B = Buffer.from("302a300506032b6570032100007684d7523d5be8000000000000000000000000000000000000000000000000", "hex");
add("pin-kid-collision-ed", "two different Ed25519 DERs with the same kid, beside the valid pair", wrap(), [{ ed25519Spki: b64(KID_A), mlDsa87Spki: PQ.publicKeyPem }, { ed25519Spki: b64(KID_B), mlDsa87Spki: PQ.publicKeyPem }, GOOD]);
add("pin-ed-text-4096", "a 4096-character Ed25519 public value, at the bound", wrap(), withEd(ED_BODY + "A".repeat(4096 - ED_BODY.length)));
add("pin-pq-text-4096", "a 4096-character ML-DSA public value, at the bound", wrap(), withPq(PQ_BODY + "A".repeat(4096 - PQ_BODY.length)));
add("pin-ed-text-4097", "a 4097-character Ed25519 public value", wrap(), withEd(ED_BODY + "A".repeat(4097 - ED_BODY.length)));
// The X25519 OID (1.3.101.110) in an Ed25519 envelope of the same length.
const edX25519 = Buffer.from(ED_DER); edX25519[8] = 0x6e;
add("pin-ed-oid-x25519", "the X25519 OID in an otherwise Ed25519 envelope", wrap(), withEd(b64(edX25519)));
// The ML-DSA-87 AlgorithmIdentifier with a NULL parameter, which pq-hybrid-01 requires absent.
const pqWithNull = Buffer.concat([Buffer.from("30820a34300d06096086480165030403130500", "hex"), PQ_DER.subarray(17)]);
add("pin-pq-params-null", "a NULL parameter in the ML-DSA-87 AlgorithmIdentifier", wrap(), withPq(b64(pqWithNull)));

add("pin-ed-base64-unpadded", "the Ed25519 public value as base64 without its padding", wrap(), withEd(ED_BODY.replace(/=+$/, "")));
const lastData = PQ_BODY.replace(/=+$/, "").slice(-1);
const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const noisy = ALPHA[ALPHA.indexOf(lastData) | 1];
add("pin-pq-noncanonical-base64", "base64 whose unused bits are set, so it does not re-encode to itself", wrap(), withPq(PQ_BODY.replace(/.(=+)$/, `${noisy}$1`)));
const PQ_LINES = PQ.publicKeyPem.split("\n");
add("pin-text-begin-trailing-space", "a space after the BEGIN line, beside the valid pair", wrap(), [{ ...GOOD, mlDsa87Spki: PQ.publicKeyPem.replace("-----BEGIN PUBLIC KEY-----", "-----BEGIN PUBLIC KEY----- ") }, GOOD]);
add("pin-text-body-tab", "a tab inside a body line, beside the valid pair", wrap(), [{ ...GOOD, mlDsa87Spki: PQ_LINES.map((l, i) => (i === 2 ? l.slice(0, 10) + "\t" + l.slice(10) : l)).join("\n") }, GOOD]);
add("pin-text-begin-lowercase", "a lowercase BEGIN line, beside the valid pair", wrap(), [{ ...GOOD, mlDsa87Spki: PQ.publicKeyPem.replace("-----BEGIN PUBLIC KEY-----", "-----begin public key-----") }, GOOD]);
add("pin-text-leading-newline", "a newline before the BEGIN line, beside the valid pair", wrap(), [{ ...GOOD, mlDsa87Spki: "\n" + PQ.publicKeyPem }, GOOD]);
add("pin-text-blank-line-mid-body", "an empty line in the middle of the body, beside the valid pair", wrap(), [{ ...GOOD, mlDsa87Spki: [...PQ_LINES.slice(0, 5), "", ...PQ_LINES.slice(5)].join("\n") }, GOOD]);
add("pin-pq-last-line-over-64", "a two-line ML-DSA PEM whose last line is longer than 64", wrap(), withPq(pemOf([PQ_BODY.slice(0, 64), PQ_BODY.slice(64)])));

add("honest-rebuilt-both", "both halves rebuilt here byte by byte", rebuilt());
add("pq-signature-4626", "an ML-DSA signature one octet short", wrap({ pqCoseHex: pqHalf({ sigMutate: (s) => s.subarray(0, 4626) }) }));
add("pq-signature-4628", "an ML-DSA signature one octet long", wrap({ pqCoseHex: pqHalf({ sigMutate: (s) => Buffer.concat([s, Buffer.from([0])]) }) }));
add("pq-signature-empty", "an empty ML-DSA signature", wrap({ pqCoseHex: pqHalf({ sigMutate: () => Buffer.alloc(0) }) }));
add("classic-signature-63", "an Ed25519 signature one octet short", rebuilt({ classic: { sigMutate: (s) => s.subarray(0, 63) } }));
add("classic-signature-65", "an Ed25519 signature one octet long", rebuilt({ classic: { sigMutate: (s) => Buffer.concat([s, Buffer.from([0])]) } }));
add("classic-signature-empty", "an empty Ed25519 signature", rebuilt({ classic: { sigMutate: () => Buffer.alloc(0) } }));
add("classic-verify-fails", "an Ed25519 signature with one bit flipped, bound by the PQ half", rebuilt({ classic: { sigMutate: (s) => { const t = Buffer.from(s); t[0] ^= 1; return t; } } }));

add("claims-missing", "the receipt has no claims member", wrap({ receipt: omit(honest.receipt, "claims") }));
add("claims-null", "claims is null", wrap({ receipt: { ...honest.receipt, claims: null } }));
add("claims-array", "claims is an array", wrap({ receipt: { ...honest.receipt, claims: [] } }));
add("claims-extra-member", "the presented claims have a member the signed ones do not", wrap({ receipt: { ...honest.receipt, claims: { ...BASE, extra: "x" } } }));
add("claims-missing-member", "the presented claims lack nonce", wrap({ receipt: { ...honest.receipt, claims: omit(BASE, "nonce") } }));
add("encoding-missing", "the receipt has no encoding member", wrap({ receipt: omit(honest.receipt, "encoding") }));
add("encoding-null", "encoding is null", wrap({ receipt: { ...honest.receipt, encoding: null } }));
add("claims-no-manifest-inconsistent", "signed noManifest false with a null manifestHash", rebuilt({ claims: { ...BASE, noManifest: false } }));
add("claims-policy-hash-upper", "a signed policyHash in uppercase hex", rebuilt({ claims: { ...BASE, policyHash: BASE.policyHash.toUpperCase() } }));
add("claims-manifest-hash-invalid", "a signed manifestHash that is not hex", rebuilt({ claims: { ...BASE, manifestHash: "zz".repeat(32), noManifest: false } }));
add("claims-prev-hash-upper", "a signed prevReceiptHash in uppercase hex", rebuilt({ claims: { ...BASE, prevReceiptHash: "AB".repeat(32) } }));
add("claims-nonce-15", "a signed nonce of 15 bytes", rebuilt({ claims: { ...BASE, nonce: "n".repeat(15) } }));
add("claims-nonce-16-utf8", "a signed nonce of eight U+00E9, 16 UTF-8 bytes", rebuilt({ claims: { ...BASE, nonce: "\u00e9".repeat(8) } }));
add("claims-payload-not-map", "the signed payload is a CBOR array", rebuilt({ classic: { payload: enc([1, 2]) } }));
add("claims-timestamp-negative", "a signed timestampMs of -1", rebuilt({ claims: { ...BASE, timestampMs: -1 } }));
add("claims-timestamp-max-safe", "a signed timestampMs of 2^53-1", rebuilt({ claims: { ...BASE, timestampMs: 9007199254740991 } }));
add("claims-timestamp-presented-overflow", "the presented timestampMs written 1e400", wrap({ receipt: { ...honest.receipt, claims: { ...BASE, timestampMs: raw("1e400") } } }));

// The hybrid profile on each half, and the hex bounds.
const CTY_CP = "application/cedulon-checkpoint+cbor";
const DIGEST = createHash("sha384").update(classicBytes).digest();
const kidEntry = [4, new Uint8Array(ISSUER.kid)];
add("classic-pair-label", "the classic half carries cedulon-pair", rebuilt({ classic: { extra: [["cedulon-pair", [1, [-19, -50], new Uint8Array(DIGEST)]]] } }));
add("classic-extra-label", "an extra protected label on the classic half", rebuilt({ classic: { extra: [[16, 61]] } }));
add("classic-alg-eddsa", "classic algorithm -8", rebuilt({ classic: { entries: [[1, -8], [3, CTY], kidEntry] } }));
add("classic-content-type-checkpoint", "the classic half carries the checkpoint content type", rebuilt({ classic: { entries: [[1, -19], [3, CTY_CP], kidEntry] } }));
add("classic-crit-alg", "crit naming alg on the classic half", rebuilt({ classic: { extra: [[2, [1]]] } }));
add("classic-crit-empty", "an empty crit on the classic half", rebuilt({ classic: { extra: [[2, []]] } }));
add("pq-alg-48", "PQ algorithm -48", wrap({ pqCoseHex: pqHalf({ alg: -48 }) }));
add("pq-content-type-checkpoint", "the PQ half carries the checkpoint content type", wrap({ pqCoseHex: pqHalf({ cty: CTY_CP }) }));
add("pq-pair-not-array", "cedulon-pair is an integer", wrap({ pqCoseHex: pqHalf({ pair: 1 }) }));
add("pq-pair-length-2", "cedulon-pair of two items", wrap({ pqCoseHex: pqHalf({ pair: [1, [-19, -50]] }) }));
add("pq-pair-length-4", "cedulon-pair of four items", wrap({ pqCoseHex: pqHalf({ pair: [1, [-19, -50], DIGEST, 0] }) }));
add("pq-pair-version-text", "cedulon-pair version as text", wrap({ pqCoseHex: pqHalf({ pair: ["1", [-19, -50], DIGEST] }) }));
add("pq-pair-algs-one", "cedulon-pair naming one algorithm", wrap({ pqCoseHex: pqHalf({ pair: [1, [-19], DIGEST] }) }));
add("pq-pair-digest-text", "cedulon-pair digest as text", wrap({ pqCoseHex: pqHalf({ pair: [1, [-19, -50], "digest"] }) }));
add("pq-pair-digest-47", "cedulon-pair digest of 47 octets", wrap({ pqCoseHex: pqHalf({ pair: [1, [-19, -50], DIGEST.subarray(0, 47)] }) }));
add("pq-pair-digest-49", "cedulon-pair digest of 49 octets", wrap({ pqCoseHex: pqHalf({ pair: [1, [-19, -50], Buffer.concat([DIGEST, Buffer.from([0])])] }) }));
add("pq-crit-empty", "an empty crit on the PQ half", wrap({ pqCoseHex: pqHalf({ extra: [[2, []]] }) }));
add("pq-crit-repeat", "crit naming alg twice on the PQ half", wrap({ pqCoseHex: pqHalf({ extra: [[2, [1, 1]]] }) }));
add("pq-tagged", "the PQ COSE_Sign1 wrapped in tag 18", wrap({ pqCoseHex: "d2" + honest.pqCoseHex }));
add("pq-unprotected-nonempty", "a non-empty unprotected header on the PQ half", wrap({ pqCoseHex: pqHalf({ unprotected: cborMap([[4, new Uint8Array(PQ.kid)]]) }) }));

const HEX = 131072;
const padHex = (h, n) => h + "0".repeat(n - h.length);
add("pq-hex-131072", "pqCoseHex padded with zero digits to 131072 characters", wrap({ pqCoseHex: padHex(honest.pqCoseHex, HEX) }));
add("pq-hex-131073", "pqCoseHex padded to 131073 characters", wrap({ pqCoseHex: padHex(honest.pqCoseHex, HEX + 1) }));
add("classic-hex-131072", "classic coseHex padded with zero digits to 131072 characters", wrap({ receipt: { ...honest.receipt, coseHex: padHex(honest.receipt.coseHex, HEX) } }));
add("classic-hex-131073", "classic coseHex padded to 131073 characters", wrap({ receipt: { ...honest.receipt, coseHex: padHex(honest.receipt.coseHex, HEX + 1) } }));
add("classic-hex-missing", "the receipt has no coseHex", wrap({ receipt: omit(honest.receipt, "coseHex") }));
add("classic-hex-empty", "classic coseHex is empty", wrap({ receipt: { ...honest.receipt, coseHex: "" } }));
add("classic-hex-null", "classic coseHex is null", wrap({ receipt: { ...honest.receipt, coseHex: null } }));
add("classic-hex-number", "classic coseHex is a number", wrap({ receipt: { ...honest.receipt, coseHex: 7 } }));
add("classic-hex-odd", "classic coseHex of odd length", wrap({ receipt: { ...honest.receipt, coseHex: honest.receipt.coseHex + "0" } }));
add("pq-hex-odd", "pqCoseHex of odd length", wrap({ pqCoseHex: honest.pqCoseHex + "0" }));
add("classic-hex-not-hex", "classic coseHex with a character outside hex", wrap({ receipt: { ...honest.receipt, coseHex: "zz" + honest.receipt.coseHex.slice(2) } }));
add("pq-hex-not-hex", "pqCoseHex with a character outside hex", wrap({ pqCoseHex: "zz" + honest.pqCoseHex.slice(2) }));

// COSE structure and headers on each half; a classic change is bound by a fresh PQ half.
{
  const ck = new Uint8Array(ISSUER.kid);
  const qk = new Uint8Array(PQ.kid);
  const drop = (label) => (e) => e.filter(([k]) => k !== label);
  const swap = (label, value) => (e) => e.map(([k, v]) => [k, k === label ? value : v]);
  add("classic-sign1-length-3", "a classic COSE_Sign1 of three items", rebuilt({ classic: { outer: (i) => i.slice(0, 3) } }));
  add("classic-sign1-not-array", "the classic COSE_Sign1 is a map", rebuilt({ classic: { outer: (i) => cborMap([[1, i[0]]]) } }));
  add("classic-unprotected-nonempty", "a non-empty unprotected header on the classic half", rebuilt({ classic: { outer: (i) => [i[0], cborMap([[4, ck]]), i[2], i[3]] } }));
  add("classic-tagged", "the classic COSE_Sign1 wrapped in tag 18", rebuilt({ classic: { post: (b) => Buffer.concat([Buffer.from([0xd2]), b]) } }));
  add("classic-trailing-octet", "one octet after the classic COSE_Sign1", rebuilt({ classic: { post: (b) => Buffer.concat([b, Buffer.from([0])]) } }));
  add("classic-protected-not-map", "the classic protected bytes hold an array", rebuilt({ classic: { protectedBytes: enc([1, -19]) } }));
  add("classic-missing-kid", "no kid on the classic half", rebuilt({ classic: { entries: [[1, -19], [3, CTY]] } }));
  add("classic-missing-cty", "no content type on the classic half", rebuilt({ classic: { entries: [[1, -19], [4, ck]] } }));
  add("classic-kid-text", "the classic kid is text", rebuilt({ classic: { entries: [[1, -19], [3, CTY], [4, "kid"]] } }));
  add("classic-alg-text", "the classic alg is text", rebuilt({ classic: { entries: [[1, "EdDSA"], [3, CTY], [4, ck]] } }));
  add("pq-sign1-length-3", "a PQ COSE_Sign1 of three items", wrap({ pqCoseHex: pqHalf({ outer: (i) => i.slice(0, 3) }) }));
  add("pq-sign1-not-array", "the PQ COSE_Sign1 is a map", wrap({ pqCoseHex: pqHalf({ outer: (i) => cborMap([[1, i[0]]]) }) }));
  add("pq-trailing-octet", "one octet after the PQ COSE_Sign1", wrap({ pqCoseHex: pqHalf({ post: (b) => Buffer.concat([b, Buffer.from([0])]) }) }));
  add("pq-protected-not-map", "the PQ protected bytes hold an array", wrap({ pqCoseHex: pqHalf({ mapEntries: () => enc([1, -50]) }) }));
  add("pq-missing-kid", "no kid on the PQ half", wrap({ pqCoseHex: pqHalf({ mapEntries: drop(4) }) }));
  add("pq-missing-cty", "no content type on the PQ half", wrap({ pqCoseHex: pqHalf({ mapEntries: drop(3) }) }));
  add("pq-kid-text", "the PQ kid is text", wrap({ pqCoseHex: pqHalf({ mapEntries: swap(4, "kid") }) }));
  add("pq-alg-text", "the PQ alg is text", wrap({ pqCoseHex: pqHalf({ mapEntries: swap(1, "ML-DSA-87") }) }));
  add("pq-kid-9", "a PQ kid of 9 octets", wrap({ pqCoseHex: pqHalf({ mapEntries: swap(4, new Uint8Array([...qk, 0])) }) }));
  for (const [side, build] of [["classic", (o) => rebuilt({ classic: o })], ["pq", (o) => wrap({ pqCoseHex: pqHalf(o) })]]) {
    const k = side === "classic" ? ck : qk;
    const ents = side === "classic" ? (e) => ({ entries: e }) : (e) => ({ mapEntries: () => e });
    const alg = side === "classic" ? -19 : -50;
    add(`${side}-sign1-length-5`, `a ${side} COSE_Sign1 of five items`, build({ outer: (i) => [...i, new Uint8Array(0)] }));
    add(`${side}-protected-type`, `the ${side} protected item is an integer`, build({ outer: (i) => [1, i[1], i[2], i[3]] }));
    add(`${side}-payload-type`, `the ${side} payload item is text`, build({ outer: (i) => [i[0], i[1], "payload", i[3]] }));
    add(`${side}-signature-type`, `the ${side} signature item is text`, build({ outer: (i) => [i[0], i[1], i[2], "signature"] }));
    add(`${side}-unprotected-null`, `the ${side} unprotected item is null`, build({ outer: (i) => [i[0], null, i[2], i[3]] }));
    add(`${side}-unprotected-array`, `the ${side} unprotected item is an array`, build({ outer: (i) => [i[0], [], i[2], i[3]] }));
    add(`${side}-cty-number`, `the ${side} content type is an integer`, build(ents([[1, alg], [3, 60], [4, k], ...(side === "pq" ? [["cedulon-pair", [1, [-19, -50], new Uint8Array(DIGEST)]]] : [])])));
    add(`${side}-kid-7`, `a ${side} kid of 7 octets`, build(ents([[1, alg], [3, CTY], [4, k.subarray(0, 7)], ...(side === "pq" ? [["cedulon-pair", [1, [-19, -50], new Uint8Array(DIGEST)]]] : [])])));
    for (const [id, crit] of [["crit-text", "alg"], ["crit-entry-text", ["alg"]], ["crit-unknown", [99]], ["crit-kid", [4]]]) {
      if (side === "pq" && id === "crit-kid") continue;
      add(`${side}-${id}`, `${side} crit ${JSON.stringify(crit)}`, build({ extra: [[2, crit]] }));
    }
    if (side === "classic") add("classic-crit-repeat", "classic crit naming alg twice", build({ extra: [[2, [1, 1]]] }));
  }
  add("classic-crit-all", "crit naming alg, content type and kid on the classic half", rebuilt({ classic: { extra: [[2, [1, 3, 4]]] } }));
  add("classic-missing-alg", "no alg on the classic half", rebuilt({ classic: { entries: [[3, CTY], [4, ck]] } }));
  add("pq-missing-alg", "no alg on the PQ half", wrap({ pqCoseHex: pqHalf({ mapEntries: drop(1) }) }));
  add("classic-kid-9", "a classic kid of 9 octets", rebuilt({ classic: { entries: [[1, -19], [3, CTY], [4, new Uint8Array([...ck, 0])]] } }));
  add("classic-crit-cty", "crit naming content type on the classic half", rebuilt({ classic: { extra: [[2, [3]]] } }));
  add("pq-crit-cty", "crit naming content type on the PQ half", wrap({ pqCoseHex: pqHalf({ extra: [[2, [3]]] }) }));
  add("pq-crit-kid", "crit naming kid on the PQ half", wrap({ pqCoseHex: pqHalf({ extra: [[2, [4]]] }) }));
  add("classic-crit-missing-target", "crit naming kid, with no kid, on the classic half", rebuilt({ classic: { entries: [[1, -19], [2, [4]], [3, CTY]] } }));
  add("pq-crit-missing-target", "crit naming kid, with no kid, on the PQ half", wrap({ pqCoseHex: pqHalf({ mapEntries: (e) => [...drop(4)(e), [2, [4]]] }) }));
  add("pq-crit-all", "crit naming alg, content type and kid on the PQ half", wrap({ pqCoseHex: pqHalf({ extra: [[2, [1, 3, 4]]] }) }));
}
add("pq-context-nonempty", "the ML-DSA signature made under a non-empty context", wrap({ pqCoseHex: pqHalf({ context: Buffer.from("cedulon") }) }));
add("pq-hex-space", "pqCoseHex with a space inside", wrap({ pqCoseHex: honest.pqCoseHex.slice(0, 10) + " " + honest.pqCoseHex.slice(11) }));

writeVectors(
  new URL("./hybrid-v1.json", import.meta.url),
  {
    format: "cedulon-verifier-vectors/hybrid-receipts/1",
    reference: "@cedulon/receipts@0.21.1 verifyHybridReceipt",
    policy: { receiptPairs: [{ ed25519Spki: ISSUER.publicKeyPem, mlDsa87Spki: PQ.publicKeyPem }] },
    // Every refusal records the reference's code and detail. The codes are all named by
    // pq-hybrid-01. Of the details, only these are named by its evidence checks; a verifier is
    // compared on the detail only when the reference's detail is one of them. ("pair-missing"
    // is named by the draft only for a missing policy member, not for the evidence label.)
    draftNamedDetails: [
      "wrapper-members", "wrapper-version", "wrapper-role", "legacy-object", "pq-absent", "pq-hex-type",
      "pq-hex-too-long", "classic-hex-absent", "classic-hex-too-long", "hex-odd", "hex-not-lowercase",
      "hex-not-hex", "cose-protected-header", "pq-alg", "claims", "kid", "pq-signature-length",
      "classic-signature-length", "classic-verify", "pq-verify", "kid-ambiguous",
    ],
    keys: { pqOther: PQ_OTHER.publicKeyPem, mlDsaSeeds: "0x01 repeated (pair), 0x02 repeated (other)" },
    cases,
  },
);
console.log(`${cases.length} cases, ${cases.filter((c) => c.reference.ok).length} verify under the reference`);
