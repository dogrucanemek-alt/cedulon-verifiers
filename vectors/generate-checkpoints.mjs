// Generates checkpoints-v1.json: epoch checkpoint cases for independent verifiers,
// each with the verdict of the published reference implementation
// (@cedulon/checkpoint@0.21.1, verifyCheckpointUnderPin).
import { writeFileSync } from "node:fs";
import { verifyCheckpointUnderPin } from "@cedulon/checkpoint";
import { ISSUER, KEYS, OTHER, byEncodedKey, cborMap, enc, hex, header as coseHeader, raw, rawMap, recorder, signSign1 } from "./lib.mjs";

const CTY_CHECKPOINT = "application/cedulon-checkpoint+cbor";
const LABELS = [
  ["epoch", -70101], ["startMs", -70102], ["endMs", -70103], ["receiptCount", -70104],
  ["chainHeadHash", -70105], ["totals", -70106], ["prevCheckpointHash", -70107],
];
const OPTIONAL = { retentionUntilMs: -70108, disputePeriodMs: -70109, countAudience: -70110 };
const T0 = 1700000000000;
const BASE = {
  epoch: 1, startMs: T0, endMs: T0 + 3_600_000, receiptCount: 2,
  chainHeadHash: "ab".repeat(32), totals: { USD: "3" }, prevCheckpointHash: null,
};

const header = (opts = {}) => coseHeader({ cty: CTY_CHECKPOINT, ...opts });
const cborValue = (name, value) =>
  name === "totals" && value !== null && typeof value === "object" && !Array.isArray(value)
    ? cborMap(Object.entries(value).sort(([a], [b]) => Buffer.compare(enc(a), enc(b))))
    : value;
function entries(claims, { drop = [], extra = [] } = {}) {
  const out = [];
  for (const [name, label] of LABELS) if (!drop.includes(name)) out.push([label, cborValue(name, claims[name])]);
  for (const [name, label] of Object.entries(OPTIONAL)) if (name in claims) out.push([label, claims[name]]);
  return [...out, ...extra];
}
const presented = (coseBytes, claims, over = {}) => ({
  claims, publicKeyPem: ISSUER.publicKeyPem, encoding: "cose", coseHex: hex(coseBytes), ...over,
});
const signed = (claims, opts, headerOpts) => presented(signSign1(header(headerOpts), enc(cborMap(entries(claims, opts)))), claims);

const { cases, add } = recorder(verifyCheckpointUnderPin);

// Honest checkpoints.
add("honest", "seven claims, totals for one currency", signed(BASE));
add("honest-genesis-empty", "an empty first epoch: null head, empty totals", signed({ ...BASE, epoch: 0, receiptCount: 0, chainHeadHash: null, totals: {} }));
add("honest-redacted-totals", "totals null inside the signature", signed({ ...BASE, totals: null }));
add("honest-linked", "a checkpoint naming the previous one", signed({ ...BASE, prevCheckpointHash: "cd".repeat(32) }));
add("honest-two-currencies", "totals for two currencies", signed({ ...BASE, totals: { EUR: "5", USD: "3" } }));
add("honest-extra-label", "a further signed label is ignored", signed(BASE, { extra: [[-79999, "beside"]] }));
add("other-pin", "the honest checkpoint under another pinned key", signed(BASE), "other");
add("presented-encoding-json", "a checkpoint does not read encoding", presented(signSign1(header(), enc(cborMap(entries(BASE)))), BASE, { encoding: "json" }));
add("presented-carried-key-other", "the carried PEM is another key; the pin decides", presented(signSign1(header(), enc(cborMap(entries(BASE)))), BASE, { publicKeyPem: OTHER.publicKeyPem }));

// Labels defined after checkpoint-02 (retention, dispute period, count audience).
add("optional-retention", "retentionUntilMs and disputePeriodMs signed and presented", signed({ ...BASE, retentionUntilMs: T0 + 7_200_000, disputePeriodMs: 86_400_000 }));
add("optional-audience-public", "countAudience public", signed({ ...BASE, countAudience: "public" }));
add("optional-audience-unknown", "countAudience outside the known roles", signed({ ...BASE, countAudience: "future-role" }));
// The same labels signed but not presented: checkpoint-02 ignores a further signed label.
add("optional-audience-unknown-unpresented", "countAudience future-role signed, the presented claims are the seven", presented(signSign1(header(), enc(cborMap(entries({ ...BASE, countAudience: "future-role" })))), BASE));
add("optional-retention-unpresented", "retentionUntilMs signed, the presented claims are the seven", presented(signSign1(header(), enc(cborMap(entries({ ...BASE, retentionUntilMs: T0 + 7_200_000 })))), BASE));

// Structure, types and grammar, re-signed under the pin.
for (const name of LABELS.map(([n]) => n)) {
  add(`missing-${name}`, `the ${name} label is absent`, signed(BASE, { drop: [name] }));
}
for (const [id, over, note] of [
  ["epoch-text", { epoch: "1" }, "epoch is text"],
  ["count-negative", { receiptCount: -1 }, "receiptCount is negative"],
  ["totals-array", { totals: ["3"] }, "totals is an array"],
  ["totals-number", { totals: { USD: 3 } }, "a totals amount is a number"],
  ["totals-amount-leading-zero", { totals: { USD: "03" } }, "a totals amount outside the amount grammar"],
  ["head-upper", { chainHeadHash: "AB".repeat(32) }, "chainHeadHash in uppercase"],
  ["head-short", { chainHeadHash: "ab".repeat(31) }, "chainHeadHash of 62 digits"],
  ["prev-short", { prevCheckpointHash: "cd".repeat(31) }, "prevCheckpointHash of 62 digits"],
  ["window-reversed", { endMs: T0 - 1 }, "endMs before startMs"],
  ["window-empty", { endMs: T0 }, "endMs equal to startMs"],
]) {
  add(`grammar-${id}`, note, signed({ ...BASE, ...over }));
}
const payload = enc(cborMap(entries(BASE)));
add("header-cty-receipt", "content type of a receipt", presented(signSign1(header({ cty: "application/cedulon-receipt+cbor" }), payload), BASE));
add("header-kid-other", "kid naming another key, signed by the pin", presented(signSign1(header({ kid: OTHER.kid }), payload), BASE));
add("header-alg-eddsa", "alg -8 instead of -19", presented(signSign1(header({ alg: -8 }), payload), BASE));
add("unprotected-nonempty", "a non-empty unprotected header", presented(signSign1(header(), payload, ISSUER, { unprotected: cborMap([[4, new Uint8Array(ISSUER.kid)]]) }), BASE));
const honestBytes = signSign1(header(), payload);
add("tagged-18", "the COSE_Sign1 wrapped in tag 18", presented(Buffer.concat([Buffer.from([0xd2]), honestBytes]), BASE));
const pairs = entries(BASE).sort(byEncodedKey);
add("payload-duplicate-key", "a claim label repeated", presented(signSign1(header(), rawMap([...pairs, pairs[0]].sort(byEncodedKey))), BASE));
const swapped = [...pairs];
[swapped[0], swapped[1]] = [swapped[1], swapped[0]];
add("payload-unsorted", "two claim labels out of order", presented(signSign1(header(), rawMap(swapped)), BASE));

// The presented object around honest bytes.
add("presented-count-differs", "presented receiptCount differs from the signed one", presented(honestBytes, { ...BASE, receiptCount: 3 }));
add("presented-totals-differ", "presented totals differ from the signed ones", presented(honestBytes, { ...BASE, totals: { USD: "4" } }));
add("presented-claims-not-object", "claims is a string", presented(honestBytes, "claims"));
add("presented-unknown-member", "the presented claims carry a member no table names", presented(honestBytes, { ...BASE, note: "beside" }));
add("presented-hex-upper", "coseHex in uppercase", presented(honestBytes, BASE, { coseHex: hex(honestBytes).toUpperCase() }));
add("signature-bit-flip", "the last signature bit flipped", (() => { const b = Buffer.from(honestBytes); b[b.length - 1] ^= 1; return presented(b, BASE); })());

// The claim matrix of a checkpoint, re-signed under the pin.
const MAX_SAFE = 9007199254740991;
/** The honest claims with one label's value given as raw CBOR. */
const withRaw = (name, rawHex, claims = BASE) => {
  const label = LABELS.find(([n]) => n === name)[1];
  const list = entries(claims).map(([k, v]) => [k, k === label ? Buffer.from(rawHex, "hex") : v]);
  return presented(signSign1(header(), rawMap(list.sort(byEncodedKey))), claims);
};
for (const name of ["epoch", "receiptCount"]) {
  add(`uint-${name}-zero`, `${name} 0`, signed({ ...BASE, [name]: 0 }));
  add(`uint-${name}-max-safe`, `${name} 2^53-1`, signed({ ...BASE, [name]: MAX_SAFE }));
}
add("uint-startMs-zero", "startMs 0", signed({ ...BASE, startMs: 0 }));
add("uint-endMs-max-safe", "endMs 2^53-1", signed({ ...BASE, endMs: MAX_SAFE }));
add("uint-startMs-max-safe", "startMs 2^53-1 with endMs 2^53-1, an empty window", signed({ ...BASE, startMs: MAX_SAFE, endMs: MAX_SAFE }));
add("uint-startMs-below-max-safe", "startMs 2^53-2 with endMs 2^53-1", signed({ ...BASE, startMs: MAX_SAFE - 1, endMs: MAX_SAFE }));
add("uint-endMs-zero", "endMs 0 with startMs 0, an empty window", signed({ ...BASE, startMs: 0, endMs: 0 }));
for (const name of ["epoch", "startMs", "endMs", "receiptCount"]) {
  if (name !== "receiptCount") add(`uint-${name}-negative`, `${name} -1`, signed({ ...BASE, [name]: -1 }));
  add(`uint-${name}-above-max-safe`, `${name} 2^53, one above the range`, withRaw(name, "1b0020000000000000"));
  add(`uint-${name}-null`, `${name} is null`, signed({ ...BASE, [name]: null }));
  add(`uint-${name}-bool`, `${name} is a bool`, signed({ ...BASE, [name]: true }));
  if (name !== "epoch") add(`uint-${name}-text`, `${name} is text`, signed({ ...BASE, [name]: String(BASE[name]) }));
}
for (const name of ["chainHeadHash", "prevCheckpointHash"]) {
  add(`hash-${name}-63`, `${name} of 63 digits`, signed({ ...BASE, [name]: "ab".repeat(31) + "a" }));
  add(`hash-${name}-65`, `${name} of 65 digits`, signed({ ...BASE, [name]: "ab".repeat(32) + "a" }));
  add(`hash-${name}-nonhex`, `${name} of 64 characters outside hex`, signed({ ...BASE, [name]: "zz".repeat(32) }));
  add(`hash-${name}-number`, `${name} is a number`, signed({ ...BASE, [name]: 7 }));
}
add("hash-prev-upper", "prevCheckpointHash in uppercase", signed({ ...BASE, prevCheckpointHash: "CD".repeat(32) }));
add("totals-key-not-text", "a totals key that is an integer", withRaw("totals", "a1016133"));
add("totals-value-null", "a totals amount that is null", signed({ ...BASE, totals: { USD: null } }));
add("totals-value-object", "a totals amount that is a map", withRaw("totals", "a163555344a0"));
add("totals-duplicate-currency", "a totals currency repeated", withRaw("totals", "a263555344613363555344613"+"3"));
{
  const two = { ...BASE, totals: { EUR: "5", USD: "3" } };
  add("totals-presented-reordered", "the same totals presented in another member order", presented(signSign1(header(), enc(cborMap(entries(two)))), { ...two, totals: { USD: "3", EUR: "5" } }));
}
add("totals-presented-null", "signed totals, presented null", presented(signSign1(header(), payload), { ...BASE, totals: null }));
{
  const redacted = { ...BASE, totals: null };
  add("totals-presented-map", "signed null totals, presented a map", presented(signSign1(header(), enc(cborMap(entries(redacted)))), BASE));
}
const honestCp = signSign1(header(), payload);
add("presented-encoding-absent", "no encoding member", (() => { const x = presented(honestCp, BASE); delete x.encoding; return x; })());
add("presented-encoding-null", "encoding is null", presented(honestCp, BASE, { encoding: null }));
add("redaction-flag-only", "signed totals, with a presented member saying the totals are redacted", presented(honestCp, BASE, { totalsRedacted: true }));
for (const [name] of LABELS) {
  add(`presented-missing-${name}`, `the presented claims lack ${name}`, presented(honestCp, (({ [name]: _, ...rest }) => rest)(BASE)));
}
add("presented-uint-exponent", "epoch written 1e0", presented(honestCp, { ...BASE, epoch: raw("1e0") }));
// COSE structure and headers of a checkpoint, re-signed under the pin.
{
  const cpPayload = payload;
  const P = new Uint8Array(header());
  const L = new Uint8Array(cpPayload);
  const S = new Uint8Array(honestCp.subarray(honestCp.length - 64));
  const outer = (items) => presented(enc(items), BASE);
  const kid = new Uint8Array(ISSUER.kid);
  const prot = (entries) => enc(cborMap(entries));
  const at = (protectedBytes) => presented(signSign1(protectedBytes, cpPayload), BASE);
  add("sign1-not-array", "the COSE_Sign1 is a map", outer(cborMap([[1, P]])));
  add("sign1-length-3", "a COSE_Sign1 of three items", outer([P, cborMap([]), L]));
  add("sign1-length-5", "a COSE_Sign1 of five items", outer([P, cborMap([]), L, S, new Uint8Array(0)]));
  add("sign1-protected-type", "the protected item is an integer", outer([1, cborMap([]), L, S]));
  add("sign1-payload-type", "the payload item is text", outer([P, cborMap([]), "payload", S]));
  add("sign1-signature-type", "the signature item is text", outer([P, cborMap([]), L, "signature"]));
  add("sign1-unprotected-null", "the unprotected item is null", outer([P, null, L, S]));
  add("sign1-unprotected-array", "the unprotected item is an array", outer([P, [], L, S]));
  add("trailing-octet", "one octet after the COSE_Sign1", presented(Buffer.concat([honestCp, Buffer.from([0])]), BASE));
  add("protected-not-map", "the protected bytes hold an array", at(enc([1, -19])));
  add("header-missing-alg", "no alg", at(prot([[3, CTY_CHECKPOINT], [4, kid]])));
  add("header-missing-cty", "no content type", at(prot([[1, -19], [4, kid]])));
  add("header-missing-kid", "no kid", at(prot([[1, -19], [3, CTY_CHECKPOINT]])));
  add("header-alg-text", "alg is text", at(prot([[1, "EdDSA"], [3, CTY_CHECKPOINT], [4, kid]])));
  add("header-cty-number", "content type is an integer", at(prot([[1, -19], [3, 60], [4, kid]])));
  add("header-kid-text", "kid is text", at(prot([[1, -19], [3, CTY_CHECKPOINT], [4, "kid"]])));
  add("header-kid-7", "a kid of 7 octets", at(prot([[1, -19], [3, CTY_CHECKPOINT], [4, kid.subarray(0, 7)]])));
  add("header-extra-label", "an extra protected label (typ 16)", at(header({ extra: [[16, 61]] })));
  add("header-crit-all", "crit naming alg, content type and kid", at(header({ extra: [[2, [1, 3, 4]]] })));
  add("header-crit-empty", "an empty crit array", at(header({ extra: [[2, []]] })));
  add("header-crit-repeat", "crit naming alg twice", at(header({ extra: [[2, [1, 1]]] })));
  add("header-crit-unknown", "crit naming an unknown label", at(header({ extra: [[2, [99]]] })));
  add("header-crit-text", "crit is text", at(header({ extra: [[2, "alg"]] })));
  add("payload-not-map", "the payload is an array", presented(signSign1(header(), enc([1, 2])), BASE));
  add("header-kid-9", "a kid of 9 octets", at(prot([[1, -19], [3, CTY_CHECKPOINT], [4, new Uint8Array([...kid, 0])]])));
  add("header-crit-alg", "crit naming alg", at(header({ extra: [[2, [1]]] })));
  add("header-crit-cty", "crit naming content type", at(header({ extra: [[2, [3]]] })));
  add("header-crit-kid", "crit naming kid", at(header({ extra: [[2, [4]]] })));
  add("header-crit-entry-text", "crit holds a text entry", at(header({ extra: [[2, ["alg"]]] })));
  add("header-crit-missing-target", "crit naming kid, with no kid", at(prot([[1, -19], [2, [4]], [3, CTY_CHECKPOINT]])));
  const sortedCp = entries(BASE).sort(byEncodedKey);
  const extraInt = (h) => presented(signSign1(header(), rawMap([...sortedCp, [-79999, Buffer.from(h, "hex")]].sort(byEncodedKey))), BASE);
  add("payload-int-min-safe", "an ignored label holding -(2^53-1)", extraInt("3b001ffffffffffffe"));
  add("payload-int-below-min-safe", "an ignored label holding -2^53", extraInt("3b001fffffffffffff"));
  add("payload-int-max-safe", "an ignored label holding 2^53-1", extraInt("1b001fffffffffffff"));
  add("payload-int-above-max-safe", "an ignored label holding 2^53", extraInt("1b0020000000000000"));
}

add("presented-uint-overflow", "epoch written 1e400, which is not finite", presented(honestCp, { ...BASE, epoch: raw("1e400") }));

const out = {
  format: "cedulon-verifier-vectors/checkpoints/1",
  reference: "@cedulon/checkpoint@0.21.1 verifyCheckpointUnderPin",
  keys: KEYS,
  cases,
};
writeFileSync(new URL("./checkpoints-v1.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log(`${cases.length} cases, ${cases.filter((c) => c.reference.ok).length} verify under the reference`);
