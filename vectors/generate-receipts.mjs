// Generates receipts-v1.json: Spend Receipt cases for independent verifiers,
// each with the verdict of the published reference implementation
// (@cedulon/receipts@0.21.1, verifyReceiptUnderPin). Keys are the RFC 8032
// Section 7.1 TEST 1 and TEST 2 seeds, so every signature is reproducible.
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";
import { cborMap, encodeCbor } from "@cedulon/cose";
import { verifyReceiptUnderPin } from "@cedulon/receipts";

const PKCS8_ED25519 = "302e020100300506032b657004220420";
function keyFromSeed(seedHex) {
  const privateKey = createPrivateKey({ key: Buffer.from(PKCS8_ED25519 + seedHex, "hex"), format: "der", type: "pkcs8" });
  const publicKeyPem = createPublicKey(privateKey).export({ type: "spki", format: "pem" }).toString();
  const spki = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  return { privateKey, publicKeyPem, kid: createHash("sha256").update(spki).digest().subarray(0, 8) };
}
const ISSUER = keyFromSeed("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
const OTHER = keyFromSeed("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");

const CTY_RECEIPT = "application/cedulon-receipt+cbor";
const LABELS = [
  ["payer", -70001], ["payee", -70002], ["amount", -70003], ["currency", -70004],
  ["policyHash", -70005], ["manifestHash", -70006], ["noManifest", -70007], ["x402PaymentRef", -70008],
  ["timestampMs", -70009], ["nonce", -70010], ["prevReceiptHash", -70011], ["outcome", -70012],
];
const POLICY = createHash("sha256").update("cedulon/appendix-policy").digest("hex");
const BASE = {
  payer: "payer-1", payee: "payee-1", amount: "1", currency: "USD", policyHash: POLICY,
  manifestHash: null, noManifest: true, x402PaymentRef: "ref-1", timestampMs: 1700000000000,
  nonce: "n100000000000000", prevReceiptHash: null, outcome: "settled",
};

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const enc = (value) => Buffer.from(encodeCbor(value));

function claimEntries(claims, { drop = [], extra = [] } = {}) {
  const out = [];
  for (const [name, label] of LABELS) {
    if (drop.includes(name)) continue;
    out.push([label, claims[name]]);
  }
  return [...out, ...extra];
}
function header({ cty = CTY_RECEIPT, kid = ISSUER.kid, alg = -19, extra = [] } = {}) {
  return enc(cborMap([[1, alg], [3, cty], [4, new Uint8Array(kid)], ...extra]));
}
function signSign1(protectedBytes, payload, key = ISSUER, { unprotected = cborMap([]) } = {}) {
  const toBeSigned = enc(["Signature1", new Uint8Array(protectedBytes), new Uint8Array(0), new Uint8Array(payload)]);
  const signature = sign(null, toBeSigned, key.privateKey);
  return enc([new Uint8Array(protectedBytes), unprotected, new Uint8Array(payload), new Uint8Array(signature)]);
}
function presented(coseBytes, claims, over = {}) {
  return { claims, signature: "", publicKeyPem: ISSUER.publicKeyPem, encoding: "cose", coseHex: hex(coseBytes), ...over };
}
// A CBOR map head followed by already-encoded pairs, in the order given.
function rawMap(pairs) {
  const n = pairs.length;
  const head = n < 24 ? Buffer.from([0xa0 | n]) : Buffer.from([0xb8, n]);
  return Buffer.concat([head, ...pairs.map(([k, v]) => Buffer.concat([enc(k), Buffer.isBuffer(v) ? v : enc(v)]))]);
}

const cases = [];
function add(id, note, p, pin = "issuer") {
  let ok;
  let threw = false;
  try {
    ok = verifyReceiptUnderPin(p, pin === "issuer" ? ISSUER.publicKeyPem : OTHER.publicKeyPem) === true;
  } catch {
    ok = false;
    threw = true;
  }
  cases.push({ id, note, pin, presented: p, reference: { ok, ...(threw ? { threw: true } : {}) } });
}
const honest = (claims, opts) => presented(signSign1(header(), enc(cborMap(claimEntries(claims, opts)))), claims);

// Honest receipts.
add("honest-settled", "a settled receipt with all twelve claims", honest(BASE));
add("honest-aborted", "an aborted receipt with a null ref", honest({ ...BASE, outcome: "aborted", x402PaymentRef: null }));
add("honest-chained", "a receipt naming a previous receipt hash", honest({ ...BASE, prevReceiptHash: "ab".repeat(32) }));
add("honest-manifest", "a receipt naming a manifest", honest({ ...BASE, manifestHash: "cd".repeat(32), noManifest: false }));
add("honest-unicode", "non-ASCII payer and payee", honest({ ...BASE, payer: "ödeyen-ğüşiöç", payee: "受取人" }));
add("honest-nonce-16-utf8", "eight U+00E9 characters are 16 UTF-8 bytes", honest({ ...BASE, nonce: "é".repeat(8) }));
add("honest-zero-amount", "amount 0 is in the grammar", honest({ ...BASE, amount: "0" }));
add("honest-extra-label", "a label the tables do not name is ignored", honest(BASE, { extra: [[-79999, "beside"]] }));
add("other-pin", "the honest receipt under another pinned key", honest(BASE), "other");

// Claim grammar, re-signed under the pin.
for (const [id, over, note] of [
  ["amount-leading-zero", { amount: "01" }, "amount outside 0|[1-9][0-9]*"],
  ["amount-decimal", { amount: "1.0" }, "amount with a decimal point"],
  ["amount-negative", { amount: "-1" }, "negative amount"],
  ["policy-hash-upper", { policyHash: POLICY.toUpperCase() }, "hash claim in uppercase"],
  ["policy-hash-short", { policyHash: POLICY.slice(2) }, "hash claim of 62 digits"],
  ["manifest-with-no-manifest", { manifestHash: "cd".repeat(32), noManifest: true }, "noManifest true beside a manifestHash"],
  ["no-manifest-false-null", { manifestHash: null, noManifest: false }, "noManifest false with a null manifestHash"],
  ["settled-null-ref", { x402PaymentRef: null }, "settled with a null ref"],
  ["nonce-15-bytes", { nonce: "n10000000000000" }, "nonce of 15 UTF-8 bytes"],
  ["outcome-other", { outcome: "pending" }, "outcome outside settled/aborted"],
  ["payer-number", { payer: 7 }, "payer is not text"],
  ["timestamp-text", { timestampMs: "1700000000000" }, "timestampMs is text"],
  ["timestamp-negative", { timestampMs: -1 }, "timestampMs is negative"],
  ["no-manifest-number", { noManifest: 1 }, "noManifest is not a bool"],
]) {
  const claims = { ...BASE, ...over };
  add(`grammar-${id}`, note, presented(signSign1(header(), enc(cborMap(claimEntries(claims)))), claims));
}
add("grammar-missing-nonce", "eleven of the twelve labels", presented(signSign1(header(), enc(cborMap(claimEntries(BASE, { drop: ["nonce"] })))), BASE));

// Structure of the COSE_Sign1 and its headers, re-signed under the pin.
const payload = enc(cborMap(claimEntries(BASE)));
add("header-alg-eddsa", "alg -8 (generic EdDSA) instead of -19", presented(signSign1(header({ alg: -8 }), payload), BASE));
add("header-cty-checkpoint", "content type of a checkpoint", presented(signSign1(header({ cty: "application/cedulon-checkpoint+cbor" }), payload), BASE));
add("header-kid-other", "kid naming another key, signed by the pin", presented(signSign1(header({ kid: OTHER.kid }), payload), BASE));
add("header-crit-empty", "an empty crit array", presented(signSign1(header({ extra: [[2, []]] }), payload), BASE));
add("header-crit-alg", "crit naming alg", presented(signSign1(header({ extra: [[2, [1]]] }), payload), BASE));
add("header-crit-unknown", "crit naming an unknown label", presented(signSign1(header({ extra: [[2, [99]]] }), payload), BASE));
add("header-crit-repeat", "crit naming alg twice", presented(signSign1(header({ extra: [[2, [1, 1]]] }), payload), BASE));
add("header-extra-label", "an extra protected label (typ 16)", presented(signSign1(header({ extra: [[16, 61]] }), payload), BASE));
add("unprotected-nonempty", "a non-empty unprotected header", presented(signSign1(header(), payload, ISSUER, { unprotected: cborMap([[4, new Uint8Array(ISSUER.kid)]]) }), BASE));
const honestBytes = signSign1(header(), payload);
add("tagged-18", "the COSE_Sign1 wrapped in tag 18", presented(Buffer.concat([Buffer.from([0xd2]), honestBytes]), BASE));
add("trailing-octet", "one octet after the COSE_Sign1", presented(Buffer.concat([honestBytes, Buffer.from([0x00])]), BASE));

// Payload encodings that are not deterministic, re-signed under the pin.
const pairs = claimEntries(BASE);
add("payload-duplicate-key", "a claim label repeated", presented(signSign1(header(), rawMap([...pairs, pairs[0]].sort((a, b) => Buffer.compare(enc(a[0]), enc(b[0]))))), BASE));
const swapped = [...pairs].sort((a, b) => Buffer.compare(enc(a[0]), enc(b[0])));
[swapped[0], swapped[1]] = [swapped[1], swapped[0]];
add("payload-unsorted", "two claim labels out of order", presented(signSign1(header(), rawMap(swapped)), BASE));
add(
  "payload-long-text-head",
  "currency text with a one-byte length head where the short head fits",
  presented(
    signSign1(
      header(),
      rawMap([...pairs].sort((a, b) => Buffer.compare(enc(a[0]), enc(b[0]))).map(([k, v]) => [k, k === -70004 ? Buffer.from("7803555344", "hex") : v])),
    ),
    BASE,
  ),
);

// The presented object around honest bytes.
add("presented-claims-differ", "presented amount differs from the signed one", presented(honestBytes, { ...BASE, amount: "2" }));
add("presented-claims-not-object", "claims is a string", presented(honestBytes, "claims"));
add("presented-encoding-json", "encoding json", presented(honestBytes, BASE, { encoding: "json" }));
add("presented-encoding-missing", "no encoding member", (() => { const p = presented(honestBytes, BASE); delete p.encoding; return p; })());
add("presented-hex-upper", "coseHex in uppercase", presented(honestBytes, BASE, { coseHex: hex(honestBytes).toUpperCase() }));
add("presented-hex-odd", "coseHex of odd length", presented(honestBytes, BASE, { coseHex: hex(honestBytes) + "0" }));
add("presented-carried-key-other", "the carried PEM is another key; the pin decides", presented(honestBytes, BASE, { publicKeyPem: OTHER.publicKeyPem }));
add("signature-bit-flip", "the last signature bit flipped", (() => { const b = Buffer.from(honestBytes); b[b.length - 1] ^= 1; return presented(b, BASE); })());

const out = {
  format: "cedulon-verifier-vectors/receipts/1",
  reference: "@cedulon/receipts@0.21.1 verifyReceiptUnderPin",
  keys: { issuer: ISSUER.publicKeyPem, other: OTHER.publicKeyPem, seeds: "RFC 8032 Section 7.1 TEST 1 (issuer) and TEST 2 (other)" },
  cases,
};
writeFileSync(new URL("./receipts-v1.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log(`${cases.length} cases, ${cases.filter((c) => c.reference.ok).length} verify under the reference`);
