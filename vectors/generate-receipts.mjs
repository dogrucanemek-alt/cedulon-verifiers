// Generates receipts-v1.json: Spend Receipt cases for independent verifiers,
// each with the verdict of the published reference implementation
// (@cedulon/receipts@0.21.1, verifyReceiptUnderPin). Keys are the RFC 8032
// Section 7.1 TEST 1 and TEST 2 seeds, so every signature is reproducible.
import { createHash } from "node:crypto";
import { hashClaimRefusal, isValidAmount, verifyReceiptUnderPin } from "@cedulon/receipts";
import { ISSUER, KEYS, OTHER, byEncodedKey, cborMap, enc, hex, header as coseHeader, raw, rawMap, recorder, signSign1, writeVectors } from "./lib.mjs";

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


function claimEntries(claims, { drop = [], extra = [] } = {}) {
  const out = [];
  for (const [name, label] of LABELS) {
    if (drop.includes(name)) continue;
    out.push([label, claims[name]]);
  }
  return [...out, ...extra];
}
const header = (opts = {}) => coseHeader({ cty: CTY_RECEIPT, ...opts });
function presented(coseBytes, claims, over = {}) {
  return { claims, signature: "", publicKeyPem: ISSUER.publicKeyPem, encoding: "cose", coseHex: hex(coseBytes), ...over };
}
const { cases, add } = recorder(verifyReceiptUnderPin);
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
add("payload-duplicate-key", "a claim label repeated", presented(signSign1(header(), rawMap([...pairs, pairs[0]].sort(byEncodedKey))), BASE));
// An integer is in -(2^53-1) through 2^53-1, even under a label the tables do not name.
const withExtraInt = (head) => presented(signSign1(header(), rawMap([...pairs, [-79999, Buffer.from(head, "hex")]].sort(byEncodedKey))), BASE);
add("payload-int-min-safe", "an ignored label holding -(2^53-1), the lowest integer in range", withExtraInt("3b001ffffffffffffe"));
add("payload-int-below-min-safe", "an ignored label holding -2^53, one below the range", withExtraInt("3b001fffffffffffff"));
add("payload-int-max-safe", "an ignored label holding 2^53-1, the highest integer in range", withExtraInt("1b001fffffffffffff"));
add("payload-int-above-max-safe", "an ignored label holding 2^53, one above the range", withExtraInt("1b0020000000000000"));
const swapped = [...pairs].sort(byEncodedKey);
[swapped[0], swapped[1]] = [swapped[1], swapped[0]];
add("payload-unsorted", "two claim labels out of order", presented(signSign1(header(), rawMap(swapped)), BASE));
add(
  "payload-long-text-head",
  "currency text with a one-byte length head where the short head fits",
  presented(
    signSign1(
      header(),
      rawMap([...pairs].sort(byEncodedKey).map(([k, v]) => [k, k === -70004 ? Buffer.from("7803555344", "hex") : v])),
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

// A presented number is the value of its JSON token (RFC 8785), not the token's text.
add("presented-timestamp-decimal", "timestampMs written 1700000000000.0", presented(honestBytes, { ...BASE, timestampMs: raw("1700000000000.0") }));
add("presented-timestamp-exponent", "timestampMs written 1.7e12", presented(honestBytes, { ...BASE, timestampMs: raw("1.7e12") }));
add("presented-timestamp-overflow", "timestampMs written 1e400, which is not finite", presented(honestBytes, { ...BASE, timestampMs: raw("1e400") }));
add("presented-timestamp-off-by-one", "timestampMs written 1700000000001", presented(honestBytes, { ...BASE, timestampMs: raw("1700000000001") }));
add("presented-timestamp-huge-integer", "timestampMs written as a 310-digit integer, which is not finite in binary64", presented(honestBytes, { ...BASE, timestampMs: raw("9".repeat(310)) }));
add("presented-unread-member-huge-integer", "a member the verifier does not read holds a 4301-digit integer; the file must still parse", presented(honestBytes, BASE, { extra: raw("1".repeat(4301)) }));


// CBOR limits and forms, COSE structure and headers, and the claim matrix, re-signed under the pin.
const sorted = [...pairs].sort(byEncodedKey);
/** The honest claims plus an ignored label whose value is the given raw CBOR. */
const withExtraRaw = (rawHex) => presented(signSign1(header(), rawMap([...sorted, [-79999, Buffer.from(rawHex, "hex")]].sort(byEncodedKey))), BASE);
const nestedArrays = (n) => "81".repeat(n) + "00";
add("cbor-depth-16", "an ignored label holding arrays so the innermost integer is at depth 16", withExtraRaw(nestedArrays(15)));
add("cbor-depth-17", "an ignored label holding arrays so the innermost integer is at depth 17", withExtraRaw(nestedArrays(16)));
add("cbor-array-4096", "an ignored label holding an array of 4096 zeros", withExtraRaw("991000" + "00".repeat(4096)));
add("cbor-array-4097", "an ignored label holding an array of 4097 zeros", withExtraRaw("991001" + "00".repeat(4097)));
const payloadOf = (n) => {
  // The honest claims plus an ignored text label, padded so the payload is exactly n octets.
  for (let len = 0; len < n; len++) {
    const text = Buffer.concat([Buffer.from([0x79, len >> 8, len & 255]), Buffer.alloc(len, 0x61)]);
    const bytes = rawMap([...sorted, [-79999, text]].sort(byEncodedKey));
    if (bytes.length === n) return bytes;
    if (bytes.length > n) break;
  }
  throw new Error(`no padding gives ${n} octets`);
};
add("cbor-map-4096-in-payload", "an ignored label holding a map of 4096 pairs", withExtraRaw("b91000" + Array.from({ length: 4096 }, (_, i) => (i < 24 ? i.toString(16).padStart(2, "0") : i < 256 ? "18" + i.toString(16).padStart(2, "0") : "19" + i.toString(16).padStart(4, "0")) + "00").join("")));
add("cbor-map-4097-in-payload", "an ignored label holding a map of 4097 pairs", withExtraRaw("b91001" + Array.from({ length: 4097 }, (_, i) => (i < 24 ? i.toString(16).padStart(2, "0") : i < 256 ? "18" + i.toString(16).padStart(2, "0") : "19" + i.toString(16).padStart(4, "0")) + "00").join("")));
add("cbor-payload-16384", "a payload of exactly 16384 octets", presented(signSign1(header(), payloadOf(16384)), BASE));
add("cbor-payload-16385", "a payload of 16385 octets", presented(signSign1(header(), payloadOf(16385)), BASE));
add("cbor-int-not-shortest", "an ignored label holding 5 written in two octets", withExtraRaw("1805"));
add("cbor-array-indefinite", "an ignored label holding an indefinite-length array", withExtraRaw("9f00ff"));
add("cbor-map-indefinite", "an ignored label holding an indefinite-length map", withExtraRaw("bf0000ff"));
add("cbor-reserved-ai", "an ignored label holding additional information 28", withExtraRaw("1c"));
add("cbor-float", "an ignored label holding a half-precision float", withExtraRaw("f93c00"));
add("cbor-undefined", "an ignored label holding undefined", withExtraRaw("f7"));
add("cbor-simple-16", "an ignored label holding simple value 16", withExtraRaw("f0"));
add("cbor-invalid-utf8", "an ignored label holding text that is not UTF-8", withExtraRaw("62c328"));
add("cbor-tag", "an ignored label holding a tagged integer", withExtraRaw("c100"));
add("cbor-nested-duplicate", "an ignored label holding a map with a repeated key", withExtraRaw("a201000100"));
add("cbor-nested-key-order", "an ignored label holding a map whose text key precedes its integer key", withExtraRaw("a26161000100"));
const mapLong = Buffer.concat([Buffer.from([0xb8, sorted.length]), rawMap(sorted).subarray(1)]);
add("cbor-map-length-not-shortest", "the payload map length in a one-octet head where the short head fits", presented(signSign1(header(), mapLong), BASE));
const honestPayload = rawMap(sorted);
add("cbor-payload-truncated", "the payload map one octet short", presented(signSign1(header(), honestPayload.subarray(0, honestPayload.length - 1)), BASE));
add("cbor-payload-trailing", "one octet after the payload map", presented(signSign1(header(), Buffer.concat([honestPayload, Buffer.from([0])])), BASE));
add("cbor-protected-trailing", "one octet after the protected map", presented(signSign1(Buffer.concat([header(), Buffer.from([0])]), honestPayload), BASE));
const protEntries = [[1, -19], [3, CTY_RECEIPT], [4, new Uint8Array(ISSUER.kid)]];
const prot = (entries) => enc(cborMap(entries));
add("cbor-protected-duplicate", "alg repeated in the protected map", presented(signSign1(rawMap([[1, -19], [1, -19], [3, CTY_RECEIPT], [4, new Uint8Array(ISSUER.kid)]]), honestPayload), BASE));
add("cbor-payload-16383", "a payload of exactly 16383 octets", presented(signSign1(header(), payloadOf(16383)), BASE));
add("grammar-timestamp-above-max-safe", "a signed timestampMs of 2^53", presented(signSign1(header(), rawMap(sorted.map(([k, v]) => [k, k === -70009 ? Buffer.from("1b0020000000000000", "hex") : v]))), BASE));
add("header-crit-missing-target", "crit naming kid, with no kid", presented(signSign1(prot([[1, -19], [2, [4]], [3, CTY_RECEIPT]]), honestPayload), BASE));

// The honest COSE_Sign1 ends with its 64-octet signature.
const honestSig = honestBytes.subarray(honestBytes.length - 64);
if (!honestPayload.equals(payload)) throw new Error("payload encodings differ");
const outer = (items) => presented(enc(items), BASE);
const P = new Uint8Array(header());
const L = new Uint8Array(honestPayload);
const S = new Uint8Array(honestSig);
add("sign1-not-array", "the COSE_Sign1 is a map", outer(cborMap([[1, P]])));
add("sign1-length-3", "a COSE_Sign1 of three items", outer([P, cborMap([]), L]));
add("sign1-length-5", "a COSE_Sign1 of five items", outer([P, cborMap([]), L, S, new Uint8Array(0)]));
add("sign1-protected-type", "the protected item is an integer", outer([1, cborMap([]), L, S]));
add("sign1-payload-type", "the payload item is text", outer([P, cborMap([]), "payload", S]));
add("sign1-signature-type", "the signature item is text", outer([P, cborMap([]), L, "signature"]));
add("sign1-unprotected-null", "the unprotected item is null", outer([P, null, L, S]));
add("sign1-unprotected-array", "the unprotected item is an array", outer([P, [], L, S]));
add("protected-not-map", "the protected bytes hold an array", presented(signSign1(enc([1, -19]), honestPayload), BASE));
add("header-missing-alg", "no alg", presented(signSign1(prot(protEntries.filter(([k]) => k !== 1)), honestPayload), BASE));
add("header-missing-cty", "no content type", presented(signSign1(prot(protEntries.filter(([k]) => k !== 3)), honestPayload), BASE));
add("header-missing-kid", "no kid", presented(signSign1(prot(protEntries.filter(([k]) => k !== 4)), honestPayload), BASE));
add("header-alg-text", "alg is text", presented(signSign1(prot([[1, "EdDSA"], [3, CTY_RECEIPT], [4, new Uint8Array(ISSUER.kid)]]), honestPayload), BASE));
add("header-cty-number", "content type is an integer", presented(signSign1(prot([[1, -19], [3, 60], [4, new Uint8Array(ISSUER.kid)]]), honestPayload), BASE));
add("header-kid-text", "kid is text", presented(signSign1(prot([[1, -19], [3, CTY_RECEIPT], [4, "kid"]]), honestPayload), BASE));
add("header-kid-7", "a kid of 7 octets", presented(signSign1(prot([[1, -19], [3, CTY_RECEIPT], [4, new Uint8Array(ISSUER.kid.subarray(0, 7))]]), honestPayload), BASE));
add("header-kid-9", "a kid of 9 octets", presented(signSign1(prot([[1, -19], [3, CTY_RECEIPT], [4, new Uint8Array(Buffer.concat([ISSUER.kid, Buffer.from([0])]))]]), honestPayload), BASE));
add("header-crit-all", "crit naming alg, content type and kid", presented(signSign1(header({ extra: [[2, [1, 3, 4]]] }), honestPayload), BASE));
add("header-crit-cty", "crit naming content type", presented(signSign1(header({ extra: [[2, [3]]] }), honestPayload), BASE));
add("header-crit-kid", "crit naming kid", presented(signSign1(header({ extra: [[2, [4]]] }), honestPayload), BASE));
add("header-crit-text", "crit is text", presented(signSign1(header({ extra: [[2, "alg"]] }), honestPayload), BASE));
add("header-crit-entry-text", "crit holds a text entry", presented(signSign1(header({ extra: [[2, ["alg"]]] }), honestPayload), BASE));
add("payload-not-map", "the payload is an array", presented(signSign1(header(), enc([1, 2])), BASE));

const NULLABLE = new Set(["manifestHash", "x402PaymentRef", "prevReceiptHash"]);
for (const [name] of LABELS) {
  if (name !== "nonce") add(`grammar-missing-${name}`, `eleven labels, ${name} absent`, presented(signSign1(header(), enc(cborMap(claimEntries(BASE, { drop: [name] })))), BASE));
  if (!NULLABLE.has(name)) {
    const claims = { ...BASE, [name]: null };
    add(`grammar-null-${name}`, `${name} is null`, presented(signSign1(header(), enc(cborMap(claimEntries(claims)))), claims));
  }
}
for (const [id, over, note] of [
  ["amount-number", { amount: 1 }, "amount is an integer"],
  ["payee-number", { payee: 7 }, "payee is not text"],
  ["ref-number", { x402PaymentRef: 7 }, "x402PaymentRef is not text"],
  ["nonce-number", { nonce: 7 }, "nonce is not text"],
  ["timestamp-bool", { timestampMs: true }, "timestampMs is a bool"],
  ["timestamp-zero", { timestampMs: 0 }, "timestampMs 0"],
  ["timestamp-max-safe", { timestampMs: 9007199254740991 }, "timestampMs 2^53-1"],
  ["nonce-15-utf8", { nonce: "\u00e9".repeat(7) + "n" }, "a nonce of 15 UTF-8 bytes, most of them two-byte"],
  ["nonce-17-utf8", { nonce: "\u00e9".repeat(8) + "n" }, "a nonce of 17 UTF-8 bytes"],
  ["payer-bool", { payer: true }, "payer is a bool"],
  ["payee-bytes", { payee: new Uint8Array([1]) }, "payee is a byte string"],
  ["currency-number", { currency: 840 }, "currency is not text"],
  ["policy-hash-number", { policyHash: 7 }, "policyHash is not text"],
  ["manifest-hash-number", { manifestHash: 7, noManifest: false }, "manifestHash is not text"],
  ["no-manifest-text", { noManifest: "true" }, "noManifest is text"],
  ["ref-bool", { x402PaymentRef: true }, "x402PaymentRef is a bool"],
  ["prev-hash-number", { prevReceiptHash: 7 }, "prevReceiptHash is not text"],
  ["outcome-number", { outcome: 1 }, "outcome is not text"],
  ["amount-bool", { amount: true }, "amount is a bool"],
  ["manifest-hash-upper", { manifestHash: "CD".repeat(32), noManifest: false }, "manifestHash in uppercase"],
  ["prev-hash-upper", { prevReceiptHash: "AB".repeat(32) }, "prevReceiptHash in uppercase"],
]) {
  const claims = { ...BASE, ...over };
  add(`grammar-${id}`, note, presented(signSign1(header(), enc(cborMap(claimEntries(claims)))), claims));
}
{
  const claims = { ...BASE, timestampMs: 0 };
  add("presented-timestamp-negative-zero", "signed timestampMs 0, presented as -0", presented(signSign1(header(), enc(cborMap(claimEntries(claims)))), { ...claims, timestampMs: raw("-0") }));
}
add("presented-timestamp-fraction", "timestampMs written 1700000000000.5", presented(honestBytes, { ...BASE, timestampMs: raw("1700000000000.5") }));
add("presented-claim-extra", "the presented claims have a member the signed ones do not", presented(honestBytes, { ...BASE, extra: "x" }));
add("presented-claim-missing", "the presented claims lack nonce", presented(honestBytes, (({ nonce, ...rest }) => rest)(BASE)));
add("presented-claims-null", "claims is null", presented(honestBytes, null));
add("presented-claims-array", "claims is an array", presented(honestBytes, []));
add("presented-signature-copy-other", "the unsigned base64 signature copy differs", presented(honestBytes, BASE, { signature: "AAAA" }));
add("presented-carried-key-null", "the carried PEM is null", presented(honestBytes, BASE, { publicKeyPem: null }));

// Beside a receipt that verifies, the grammar findings the reference's own checks give for its claims.
const FINDING_NAMES = ["malformed-amount", "malformed-policy-hash", "malformed-manifest-hash", "malformed-prev-receipt-hash"];
for (const c of cases) {
  if (!c.reference.ok) continue;
  const claims = JSON.parse(JSON.stringify(c.presented)).claims;
  const found = [];
  if (!isValidAmount(claims.amount)) found.push("malformed-amount");
  for (const [field, nullable] of [["policyHash", false], ["manifestHash", true], ["prevReceiptHash", true]]) {
    const name = hashClaimRefusal(field, claims[field], nullable);
    if (name) found.push(name);
  }
  c.reference.findings = found;
}

const out = {
  format: "cedulon-verifier-vectors/receipts/1",
  findingNames: FINDING_NAMES,
  reference: "@cedulon/receipts@0.21.1 verifyReceiptUnderPin",
  keys: KEYS,
  cases,
};
writeVectors(new URL("./receipts-v1.json", import.meta.url), out);
console.log(`${cases.length} cases, ${cases.filter((c) => c.reference.ok).length} verify under the reference`);
