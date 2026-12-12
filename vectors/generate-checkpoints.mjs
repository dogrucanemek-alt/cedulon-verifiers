// Generates checkpoints-v1.json: epoch checkpoint cases for independent verifiers,
// each with the verdict of the published reference implementation
// (@cedulon/checkpoint@0.21.1, verifyCheckpointUnderPin).
import { writeFileSync } from "node:fs";
import { verifyCheckpointUnderPin } from "@cedulon/checkpoint";
import { ISSUER, KEYS, OTHER, byEncodedKey, cborMap, enc, hex, header as coseHeader, rawMap, recorder, signSign1 } from "./lib.mjs";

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

const out = {
  format: "cedulon-verifier-vectors/checkpoints/1",
  reference: "@cedulon/checkpoint@0.21.1 verifyCheckpointUnderPin",
  keys: KEYS,
  cases,
};
writeFileSync(new URL("./checkpoints-v1.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log(`${cases.length} cases, ${cases.filter((c) => c.reference.ok).length} verify under the reference`);
