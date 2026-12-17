import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createPrivateKey } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadVerdicts, verdictDiffs } from "./erasure-verdicts.mjs";

const dir = path.dirname(fileURLToPath(import.meta.url));
const PUBLISHED = ["@cedulon/cose", "@cedulon/core", "@cedulon/receipts"];

function vectorNames() {
  return readdirSync(dir)
    .filter((name) => name.endsWith("-v1.json") || name === "sealed-v2.json")
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

const SIGNATURES_NOTE = "ML-DSA-87 signing is hedged, so regenerating changes signature bytes and not the verdicts";

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sameKeys(value, keys) {
  const got = Object.keys(value).sort();
  const want = [...keys].sort();
  return got.length === want.length && got.every((key, i) => key === want[i]);
}

/**
 * Why a reference block is not exactly the published packages and the
 * signatures note, or null. Only these members and values are allowed, so a
 * commit, a tarball or any other source cannot be named.
 */
export function referenceProblem(ref) {
  if (!isObject(ref)) return "reference block is not an object";
  if (!sameKeys(ref, ["packages", "signatures"])) return "reference members are not packages and signatures";
  if (ref.signatures !== SIGNATURES_NOTE) return "reference signatures note differs";
  if (!isObject(ref.packages) || !sameKeys(ref.packages, PUBLISHED)) return "reference packages are not the published three";
  for (const name of PUBLISHED) {
    const pin = ref.packages[name];
    if (!isObject(pin) || !sameKeys(pin, ["integrity", "version"])) return `${name} pin members are not version and integrity`;
    if (typeof pin.version !== "string" || !/^\d+\.\d+\.\d+$/.test(pin.version)) return `${name} version is not a release`;
    if (typeof pin.integrity !== "string" || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(pin.integrity)) return `${name} integrity is not sha512`;
  }
  return null;
}

test("SHA256SUMS covers every vector file", () => {
  const text = readFileSync(path.join(dir, "SHA256SUMS"), "utf8");
  assert.equal(text.includes("\r"), false);
  assert.equal(text.endsWith("\n"), true);
  const lines = text.split("\n").filter((line) => line.length > 0);
  const names = [];
  for (const line of lines) {
    const match = /^([0-9a-f]{64})  (.+)$/.exec(line);
    assert.ok(match, line);
    const digest = createHash("sha256").update(readFileSync(path.join(dir, match[2]))).digest("hex");
    assert.equal(digest, match[1], match[2]);
    names.push(match[2]);
  }
  assert.deepEqual(names, vectorNames());
  assert.equal(names.includes("SHA256SUMS"), false);
  assert.equal(names.includes("erasure-v1.json"), true);
});

// JSON.parse keeps the last of two members with one name, so a second
// member could hide behind the one the checks read. The erasure files are
// written as JSON.stringify(value, null, 2) plus a newline; any other text,
// such as a repeated member, fails here.
test("the erasure files are exactly the generator's JSON form", () => {
  for (const name of ["erasure-v1.json", "erasure-verdicts.json"]) {
    const text = readFileSync(path.join(dir, name), "utf8");
    assert.equal(text, JSON.stringify(JSON.parse(text), null, 2) + "\n", name);
  }
});

test("erasure reference names the published 0.23.0 packages", () => {
  const file = JSON.parse(readFileSync(path.join(dir, "erasure-v1.json"), "utf8"));
  const lock = JSON.parse(readFileSync(path.join(dir, "erasure-0230", "package-lock.json"), "utf8"));
  assert.equal(referenceProblem(file.reference), null);
  assert.deepEqual(Object.keys(file.reference.packages), PUBLISHED);
  for (const name of PUBLISHED) {
    const pin = file.reference.packages[name];
    const locked = lock.packages[`node_modules/${name}`];
    assert.equal(pin.version, "0.23.0", name);
    assert.match(pin.integrity, /^sha512-[A-Za-z0-9+/]+={0,2}$/, name);
    assert.equal(pin.integrity, locked.integrity, name);
    assert.equal(locked.version, "0.23.0", name);
    assert.equal(locked.resolved.startsWith("https://registry.npmjs.org/@cedulon/"), true, name);
  }
});

test("a reference block with any other member or value fails the check", () => {
  const file = JSON.parse(readFileSync(path.join(dir, "erasure-v1.json"), "utf8"));
  const good = file.reference;
  const pins = good.packages;
  const first = PUBLISHED[0];
  assert.equal(referenceProblem({ ...good, commit: "0123abc" }), "reference members are not packages and signatures");
  assert.equal(referenceProblem({ ...good, signatures: "built from commit 0123abc" }), "reference signatures note differs");
  assert.equal(
    referenceProblem({ ...good, packages: { ...pins, "example-0.0.0.tgz": pins[first] } }),
    "reference packages are not the published three",
  );
  assert.equal(
    referenceProblem({ ...good, packages: { ...pins, [first]: { ...pins[first], source: "example-0.0.0.tar.gz" } } }),
    `${first} pin members are not version and integrity`,
  );
  assert.equal(
    referenceProblem({ ...good, packages: { ...pins, [first]: { ...pins[first], version: "0.0.0-local" } } }),
    `${first} version is not a release`,
  );
  assert.equal(
    referenceProblem({ ...good, packages: { ...pins, [first]: { ...pins[first], integrity: "sha1-AAAA" } } }),
    `${first} integrity is not sha512`,
  );
});

test("erasure ids, verdicts and codes match erasure-verdicts.json", () => {
  const file = JSON.parse(readFileSync(path.join(dir, "erasure-v1.json"), "utf8"));
  const diffs = verdictDiffs(loadVerdicts(dir), file.cases);
  assert.deepEqual(diffs, [], diffs.join("\n"));
});

const DISPUTE_PACKAGES = [
  "@cedulon/core",
  "@cedulon/cose",
  "@cedulon/receipts",
  "@cedulon/audit",
  "@cedulon/checkpoint",
  "@cedulon/effect-extract",
  "@cedulon/manifest",
  "@cedulon/x402-adapter",
];

// Names and kinds, in this order. The first twenty-five rows follow
// spec/notes/disclosure-record.md at Cedulon tag v0.23.0.
// Seven opening refusals, then seven disclosure refusals, then the accepted disclosure
// (disclosure-accepted). The seven retention refusals follow that acceptance, so
// retention-claim-undisclosed is the row after retention-until-exceeded, not part of
// an earlier refusal block. The next two rows are the report codes
// recipient-retention-unstated and recipient-claims-exceed-check. dispute-accepted
// closes that list. The twenty rows after it corrupt one hex member of an accepted
// chain: the opening coseHex, the disclosure coseHex, the disclosure pqCoseHex, and
// the retention coseHex. Each member is uppercase, one digit longer, ended with zz,
// followed by 00, or empty.
const NOTE_CASES = [
  ["dispute-shape", "opening"],
  ["missing-dispute-id", "opening"],
  ["unpinned-signer", "opening"],
  ["receipt-unheld", "opening"],
  ["cbor-too-large", "opening"],
  ["opener-mismatch", "opening"],
  ["unknown-check", "opening"],
  ["pq-signature-missing", "disclosure"],
  ["opening-unverified", "disclosure"],
  ["dispute-id-mismatch", "disclosure"],
  ["recipient-not-party", "disclosure"],
  ["structural-claim", "disclosure"],
  ["claim-not-requested", "disclosure"],
  ["claim-outside-check", "disclosure"],
  ["disclosure-accepted", "disclosure"],
  ["retention-dispute-mismatch", "dispute"],
  ["retention-thumbprint-mismatch", "dispute"],
  ["retention-record-hash", "dispute"],
  ["retention-signature", "dispute"],
  ["retention-check-not-opened", "dispute"],
  ["retention-until-exceeded", "dispute"],
  ["retention-claim-undisclosed", "dispute"],
  ["recipient-retention-unstated", "dispute"],
  ["recipient-claims-exceed-check", "dispute"],
  ["dispute-accepted", "dispute"],
];
const HEX_MEMBER_CASES = [
  ["opening-uppercase", "opening"],
  ["opening-extra-digit", "opening"],
  ["opening-last-byte-zz", "opening"],
  ["opening-appended-00", "opening"],
  ["opening-empty", "opening"],
  ["disclosure-cose-uppercase", "disclosure"],
  ["disclosure-cose-extra-digit", "disclosure"],
  ["disclosure-cose-last-byte-zz", "disclosure"],
  ["disclosure-cose-appended-00", "disclosure"],
  ["disclosure-cose-empty", "disclosure"],
  ["disclosure-pq-uppercase", "disclosure"],
  ["disclosure-pq-extra-digit", "disclosure"],
  ["disclosure-pq-last-byte-zz", "disclosure"],
  ["disclosure-pq-appended-00", "disclosure"],
  ["disclosure-pq-empty", "disclosure"],
  ["retention-uppercase", "dispute"],
  ["retention-extra-digit", "dispute"],
  ["retention-last-byte-zz", "dispute"],
  ["retention-appended-00", "dispute"],
  ["retention-empty", "dispute"],
];
const DISPUTE_CASES = NOTE_CASES.concat(HEX_MEMBER_CASES);
const HEX_MEMBER_IDS = new Set(HEX_MEMBER_CASES.map(([id]) => id));

/**
 * Why a dispute reference block is not exactly the eight published packages
 * and the signatures note, or null.
 */
export function disputeReferenceProblem(ref) {
  if (!isObject(ref)) return "reference block is not an object";
  if (!sameKeys(ref, ["packages", "signatures"])) return "reference members are not packages and signatures";
  if (ref.signatures !== SIGNATURES_NOTE) return "reference signatures note differs";
  if (!isObject(ref.packages) || !sameKeys(ref.packages, DISPUTE_PACKAGES)) {
    return "reference packages are not the published eight";
  }
  for (const name of DISPUTE_PACKAGES) {
    const pin = ref.packages[name];
    if (!isObject(pin) || !sameKeys(pin, ["integrity", "version"])) return `${name} pin members are not version and integrity`;
    if (typeof pin.version !== "string" || !/^\d+\.\d+\.\d+$/.test(pin.version)) return `${name} version is not a release`;
    if (typeof pin.integrity !== "string" || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(pin.integrity)) return `${name} integrity is not sha512`;
  }
  return null;
}

function stringList(value) {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function disputeReportOk(report) {
  if (!isObject(report) || typeof report.ok !== "boolean") return false;
  if (report.guarantee !== "conditional" && report.guarantee !== "unconditional") return false;
  if (!stringList(report.findings) || !stringList(report.warnings)) return false;
  const keys = Object.keys(report);
  if (!["ok", "guarantee", "findings", "warnings"].every((key) => keys.includes(key))) return false;
  if (!keys.every((key) => ["ok", "guarantee", "findings", "warnings", "refused"].includes(key))) return false;
  if (Object.hasOwn(report, "refused") && typeof report.refused !== "string") return false;
  return true;
}

function openingInputOk(row) {
  const opening = row.opening;
  return isObject(opening) &&
    isObject(opening.claims) &&
    typeof opening.coseHex === "string" &&
    typeof opening.publicKeyPem === "string" &&
    typeof opening.signature === "string";
}

function disclosureInputOk(record) {
  return isObject(record) &&
    record.hybrid === 1 &&
    typeof record.pqCoseHex === "string" &&
    isObject(record.receipt) &&
    record.receipt.encoding === "cose" &&
    isObject(record.receipt.claims) &&
    typeof record.receipt.coseHex === "string" &&
    typeof record.receipt.publicKeyPem === "string" &&
    typeof record.receipt.signature === "string";
}

function retentionInputOk(statement) {
  return isObject(statement) &&
    isObject(statement.claims) &&
    typeof statement.coseHex === "string" &&
    typeof statement.publicKeyPem === "string" &&
    typeof statement.signature === "string";
}

function pinsOk(pins) {
  return isObject(pins) &&
    sameKeys(pins, ["arbiterPem", "issuerRootPem", "payeeRootPem"]) &&
    stringList(pins.issuerRootPem) &&
    stringList(pins.payeeRootPem) &&
    stringList(pins.arbiterPem);
}

function policyOk(policy) {
  return isObject(policy) &&
    policy.mode === "hybrid" &&
    typeof policy.issuerId === "string" &&
    Array.isArray(policy.receiptPairs) &&
    Array.isArray(policy.checkpointPairs);
}

function codeExpected(expected, id) {
  return isObject(expected) && sameKeys(expected, ["code", "ok"]) && expected.ok === false && expected.code === id;
}

function namedRefusal(expected) {
  return isObject(expected) && sameKeys(expected, ["code", "ok"]) && expected.ok === false &&
    typeof expected.code === "string" && expected.code.length > 0;
}

test("dispute-v1.json is the generator's JSON form", () => {
  const text = readFileSync(path.join(dir, "dispute-v1.json"), "utf8");
  assert.equal(text.includes("\r"), false);
  assert.equal(text, JSON.stringify(JSON.parse(text), null, 2) + "\n");
});

test("dispute case names and kinds match the inventory", () => {
  const file = JSON.parse(readFileSync(path.join(dir, "dispute-v1.json"), "utf8"));
  assert.equal(file.format, "cedulon-verifier-vectors/dispute/1");
  assert.equal(NOTE_CASES.length, 25);
  assert.equal(HEX_MEMBER_CASES.length, 20);
  assert.deepEqual(file.cases.slice(0, NOTE_CASES.length).map((row) => [row.id, row.kind]), NOTE_CASES);
  assert.deepEqual(file.cases.map((row) => [row.id, row.kind]), DISPUTE_CASES);
});

test("each dispute case has its inputs and an expected result", () => {
  const file = JSON.parse(readFileSync(path.join(dir, "dispute-v1.json"), "utf8"));
  const retentionRefusals = new Set([
    "retention-dispute-mismatch",
    "retention-thumbprint-mismatch",
    "retention-record-hash",
    "retention-signature",
    "retention-check-not-opened",
    "retention-until-exceeded",
    "retention-claim-undisclosed",
  ]);
  for (const row of file.cases) {
    assert.equal(typeof row.note, "string", row.id);
    assert.equal(row.note.length > 0, true, row.id);
    assert.equal(stringList(row.heldReceiptHashes), true, row.id);
    assert.equal(pinsOk(row.pins), true, row.id);
    if (row.kind === "opening") {
      assert.equal(openingInputOk(row), true, row.id);
      if (HEX_MEMBER_IDS.has(row.id)) {
        assert.equal(namedRefusal(row.expected), true, row.id);
      } else {
        assert.equal(codeExpected(row.expected, row.id), true, row.id);
      }
      assert.equal(isObject(row.chain), true, row.id);
      assert.equal(disclosureInputOk(row.chain.disclosure), true, row.id);
      assert.equal(policyOk(row.chain.policy), true, row.id);
      assert.equal(disputeReportOk(row.chain.report), true, row.id);
      assert.equal(row.chain.report.ok, false, row.id);
      assert.equal(row.chain.report.guarantee, "conditional", row.id);
      assert.equal(row.chain.report.refused, "opening-unverified", row.id);
      assert.deepEqual(row.chain.report.findings, [], row.id);
      assert.deepEqual(row.chain.report.warnings, [], row.id);
      if (row.id === "unknown-check") assert.deepEqual(row.opening.claims.checks, ["not-a-check"]);
      continue;
    }
    if (row.kind === "disclosure") {
      assert.equal(disclosureInputOk(row.disclosure), true, row.id);
      assert.equal(openingInputOk(row), true, row.id);
      assert.equal(policyOk(row.policy), true, row.id);
      if (row.id === "disclosure-accepted") {
        assert.equal(isObject(row.expected) && sameKeys(row.expected, ["ok"]) && row.expected.ok === true, true);
      } else if (HEX_MEMBER_IDS.has(row.id)) {
        assert.equal(namedRefusal(row.expected), true, row.id);
      } else {
        assert.equal(codeExpected(row.expected, row.id), true, row.id);
      }
      if (row.id === "pq-signature-missing") assert.equal(row.disclosure.pqCoseHex, "");
      continue;
    }
    assert.equal(row.kind, "dispute", row.id);
    assert.equal(openingInputOk(row), true, row.id);
    assert.equal(disclosureInputOk(row.disclosure), true, row.id);
    assert.equal(policyOk(row.policy), true, row.id);
    assert.equal(disputeReportOk(row.expected), true, row.id);
    if (row.id === "recipient-retention-unstated") {
      assert.equal(Object.hasOwn(row, "retention"), false);
      assert.equal(row.expected.ok, true);
      assert.equal(row.expected.guarantee, "conditional");
      assert.equal(Object.hasOwn(row.expected, "refused"), false);
      assert.deepEqual(row.expected.findings, []);
      assert.deepEqual(row.expected.warnings, ["recipient-retention-unstated"]);
      continue;
    }
    assert.equal(retentionInputOk(row.retention), true, row.id);
    if (row.id === "recipient-claims-exceed-check") {
      assert.equal(row.expected.ok, false);
      assert.equal(row.expected.guarantee, "unconditional");
      assert.equal(Object.hasOwn(row.expected, "refused"), false);
      assert.deepEqual(row.expected.findings, ["recipient-claims-exceed-check", "recipient-claims-exceed-check"]);
      assert.deepEqual(row.expected.warnings, []);
      continue;
    }
    if (row.id === "dispute-accepted") {
      assert.equal(row.expected.ok, true);
      assert.equal(row.expected.guarantee, "unconditional");
      assert.equal(Object.hasOwn(row.expected, "refused"), false);
      assert.deepEqual(row.expected.findings, []);
      assert.deepEqual(row.expected.warnings, []);
      continue;
    }
    if (HEX_MEMBER_IDS.has(row.id)) {
      assert.equal(row.expected.ok, false, row.id);
      assert.equal(row.expected.guarantee, "conditional", row.id);
      assert.equal(typeof row.expected.refused === "string" && row.expected.refused.length > 0, true, row.id);
      assert.deepEqual(row.expected.findings, [], row.id);
      assert.deepEqual(row.expected.warnings, [], row.id);
      continue;
    }
    assert.equal(retentionRefusals.has(row.id), true, row.id);
    assert.equal(row.expected.ok, false, row.id);
    assert.equal(row.expected.guarantee, "conditional", row.id);
    assert.equal(row.expected.refused, row.id, row.id);
    assert.deepEqual(row.expected.findings, [], row.id);
    assert.deepEqual(row.expected.warnings, [], row.id);
  }
});

test("dispute reference names the published 0.23.0 packages", () => {
  const file = JSON.parse(readFileSync(path.join(dir, "dispute-v1.json"), "utf8"));
  const lock = JSON.parse(readFileSync(path.join(dir, "dispute-0230", "package-lock.json"), "utf8"));
  assert.equal(disputeReferenceProblem(file.reference), null);
  assert.deepEqual(Object.keys(file.reference.packages), DISPUTE_PACKAGES);
  const lockedNames = Object.keys(lock.packages)
    .filter((key) => key.startsWith("node_modules/@cedulon/"))
    .map((key) => key.slice("node_modules/".length))
    .sort();
  assert.deepEqual(lockedNames, [...DISPUTE_PACKAGES].sort());
  for (const name of DISPUTE_PACKAGES) {
    const pin = file.reference.packages[name];
    const locked = lock.packages[`node_modules/${name}`];
    assert.equal(pin.version, "0.23.0", name);
    assert.match(pin.integrity, /^sha512-[A-Za-z0-9+/]+={0,2}$/, name);
    assert.equal(pin.integrity, locked.integrity, name);
    assert.equal(locked.version, "0.23.0", name);
    assert.equal(locked.resolved.startsWith("https://registry.npmjs.org/@cedulon/"), true, name);
  }
});

test("a dispute reference block with any other member or package fails the check", () => {
  const file = JSON.parse(readFileSync(path.join(dir, "dispute-v1.json"), "utf8"));
  const good = file.reference;
  const pins = good.packages;
  const first = DISPUTE_PACKAGES[0];
  const extra = "@cedulon/disclosure-hpke";
  assert.equal(disputeReferenceProblem({ ...good, commit: "0123abc" }), "reference members are not packages and signatures");
  assert.equal(disputeReferenceProblem({ ...good, signatures: "built from commit 0123abc" }), "reference signatures note differs");
  assert.equal(
    disputeReferenceProblem({ ...good, packages: { ...pins, [extra]: pins[first] } }),
    "reference packages are not the published eight",
  );
  const dropped = { ...pins };
  delete dropped[first];
  assert.equal(
    disputeReferenceProblem({ ...good, packages: dropped }),
    "reference packages are not the published eight",
  );
  assert.equal(
    disputeReferenceProblem({ ...good, packages: { ...pins, [first]: { ...pins[first], source: "example-0.0.0.tar.gz" } } }),
    `${first} pin members are not version and integrity`,
  );
});

const SEALED_PACKAGES = {
  "@cedulon/audit": "0.23.0",
  "@cedulon/checkpoint": "0.23.0",
  "@cedulon/core": "0.23.0",
  "@cedulon/cose": "0.23.0",
  "@cedulon/disclosure-hpke": "0.23.0",
  "@cedulon/effect-extract": "0.23.0",
  "@cedulon/manifest": "0.23.0",
  "@cedulon/receipts": "0.23.0",
  "@cedulon/x402-adapter": "0.23.0",
  hpke: "1.1.10",
};
const SEALED_SIGNATURES_NOTE = "HPKE encapsulation, SD-CWT salts, the key binding token cti and ML-DSA-87 signing are randomized, so regenerating changes those bytes and not the case ids, verdicts, codes, opened claims or plaintext lengths";
const SEALED_V2_PACKAGES = {
  "@cedulon/audit": "0.25.0",
  "@cedulon/checkpoint": "0.25.0",
  "@cedulon/core": "0.25.0",
  "@cedulon/cose": "0.25.0",
  "@cedulon/disclosure-hpke": "0.25.0",
  "@cedulon/effect-extract": "0.25.0",
  "@cedulon/manifest": "0.25.0",
  "@cedulon/receipts": "0.25.0",
  "@cedulon/x402-adapter": "0.25.0",
  hpke: "1.1.10",
};
const SEALED_V2_CASES = {
  holder: [
    ["compact", null],
    ["two-element", "pq-signature-missing"],
    ["holder-changed", "pq-signature-bad"],
    ["holder-foreign", "pq-suite-mismatch"],
    ["issuer-payload", "disclosure-encoding"],
  ],
  classic: [
    ["classic", null],
  ],
};
const SEALED_CASES = [
  ["positive", null],
  ["neg-pq-absent", "pq-signature-missing"],
  ["neg-ciphertext", "disclosure-open-failed"],
  ["neg-aad", "disclosure-open-failed"],
  ["neg-kid", "disclosure-kid"],
  ["neg-statement-hash", "disclosure-statement-hash"],
  ["neg-alg", "disclosure-alg"],
  ["neg-detached", "disclosure-encoding"],
];

function readSealed() {
  return JSON.parse(readFileSync(path.join(dir, "sealed-v1.json"), "utf8"));
}

function isHash(value) {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

function isHex(value) {
  return typeof value === "string" && value.length % 2 === 0 && /^[0-9a-f]*$/.test(value);
}

/**
 * Why a sealed reference block is not exactly the locked packages and the
 * randomization note, or null.
 */
export function sealedReferenceProblem(ref) {
  if (!isObject(ref)) return "reference block is not an object";
  if (!sameKeys(ref, ["packages", "signatures"])) return "reference members are not packages and signatures";
  if (ref.signatures !== SEALED_SIGNATURES_NOTE) return "reference signatures note differs";
  const names = Object.keys(SEALED_PACKAGES);
  if (!isObject(ref.packages) || !sameKeys(ref.packages, names)) return "reference packages are not the locked ten";
  for (const name of names) {
    const pin = ref.packages[name];
    if (!isObject(pin) || !sameKeys(pin, ["integrity", "version"])) return `${name} pin members are not version and integrity`;
    if (pin.version !== SEALED_PACKAGES[name]) return `${name} version is not ${SEALED_PACKAGES[name]}`;
    if (typeof pin.integrity !== "string" || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(pin.integrity)) return `${name} integrity is not sha512`;
  }
  return null;
}

test("sealed-v1.json is the generator's JSON form", () => {
  const text = readFileSync(path.join(dir, "sealed-v1.json"), "utf8");
  assert.equal(text, JSON.stringify(JSON.parse(text), null, 2) + "\n");
});

test("sealed reference names every package of the sealed-0230 lockfile", () => {
  const file = readSealed();
  const lock = JSON.parse(readFileSync(path.join(dir, "sealed-0230", "package-lock.json"), "utf8"));
  assert.equal(file.format, "cedulon-verifier-vectors/sealed/1");
  assert.equal(sealedReferenceProblem(file.reference), null);
  assert.deepEqual(lock.packages[""].dependencies, {
    "@cedulon/cose": "0.23.0",
    "@cedulon/disclosure-hpke": "0.23.0",
    "@cedulon/receipts": "0.23.0",
  });
  const lockedNames = Object.keys(lock.packages).filter((key) => key !== "").sort();
  assert.deepEqual(lockedNames, Object.keys(SEALED_PACKAGES).map((name) => `node_modules/${name}`).sort());
  for (const [name, version] of Object.entries(SEALED_PACKAGES)) {
    const locked = lock.packages[`node_modules/${name}`];
    assert.equal(locked.version, version, name);
    assert.equal(file.reference.packages[name].integrity, locked.integrity, name);
    assert.equal(locked.resolved, `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${version}.tgz`, name);
  }
});

test("a sealed reference block with any other member or package fails the check", () => {
  const good = readSealed().reference;
  const pins = good.packages;
  assert.equal(sealedReferenceProblem({ ...good, commit: "0123abc" }), "reference members are not packages and signatures");
  assert.equal(sealedReferenceProblem({ ...good, signatures: "built from commit 0123abc" }), "reference signatures note differs");
  const dropped = { ...pins };
  delete dropped.hpke;
  assert.equal(sealedReferenceProblem({ ...good, packages: dropped }), "reference packages are not the locked ten");
  assert.equal(
    sealedReferenceProblem({ ...good, packages: { ...pins, hpke: { ...pins.hpke, version: "1.1.11" } } }),
    "hpke version is not 1.1.10",
  );
});

test("sealed cases are the eight of the design, in order, with their verdicts", () => {
  const file = readSealed();
  assert.deepEqual(file.cases.map((row) => [row.id, row.expected.code ?? null]), SEALED_CASES);
  const order = file.record.receiptHashes;
  assert.equal(order.length, 2);
  assert.equal(order.every(isHash), true);
  assert.equal(isHash(file.record.recipient), true);
  assert.equal(isHash(file.record.disclosureRecordHash), true);
  assert.deepEqual(file.record.claims.map((row) => row.receiptHash), order);
  assert.deepEqual(file.heldReceiptHashes, order);
  assert.equal(isHash(file.recipient.kemStatementHash), true);
  assert.match(file.recipient.privateKey, /^[0-9a-f]{64}$/);
  assert.match(file.recipient.publicKey, /^[0-9a-f]{3330}$/);
  for (const row of file.cases) {
    assert.equal(typeof row.note, "string", row.id);
    assert.equal(row.sealed.length, 2, row.id);
    for (const object of row.sealed) {
      assert.equal(object.hybrid, 1, row.id);
      assert.equal(isHex(object.receipt.coseHex), true, row.id);
    }
    if (row.id === "neg-pq-absent") {
      assert.equal(Object.hasOwn(row.sealed[1], "pqCoseHex"), false);
    } else {
      assert.equal(isHex(row.sealed[1].pqCoseHex) && row.sealed[1].pqCoseHex !== "", true, row.id);
    }
    if (row.id === "positive") {
      assert.deepEqual(Object.keys(row.expected).sort(), ["plaintexts", "receipts", "verdict"]);
      assert.equal(row.expected.verdict, "opened");
      assert.deepEqual(row.expected.receipts.map((item) => item.receiptHash), order);
      assert.equal(row.expected.plaintexts.length, 2);
      for (const hex of row.expected.plaintexts) {
        assert.equal(isHex(hex), true);
        assert.equal((hex.length / 2) % 1024, 0, "a sealed plaintext is padded to a multiple of 1024 octets");
      }
      for (const item of row.expected.receipts) {
        for (const claim of item.claims) {
          assert.deepEqual(Object.keys(claim).sort(), ["disclosed", "key", "name", "value"], row.id);
        }
      }
    } else {
      assert.deepEqual(Object.keys(row.expected).sort(), ["code", "verdict"], row.id);
      assert.equal(row.expected.verdict, "refused", row.id);
      assert.deepEqual(row.sealed[0], file.cases[0].sealed[0], `${row.id} keeps the first object`);
      assert.notDeepEqual(row.sealed[1], file.cases[0].sealed[1], `${row.id} changes the second object`);
    }
  }
});

test("each authorized claim is opened, disclosed where the receipt redacts it", () => {
  const file = readSealed();
  const opened = file.cases[0].expected.receipts;
  const business = (item) => item.claims.filter((claim) => ["payer", "payee", "amount", "currency", "x402PaymentRef"].includes(claim.name));
  // receiptHashes are sorted, so either receipt may be first.
  const seen = opened.map((item) => JSON.stringify(business(item).map((claim) => [claim.name, claim.value, claim.disclosed]).sort())).sort();
  assert.deepEqual(seen, [
    JSON.stringify([["amount", "1250", true]]),
    JSON.stringify([["amount", "7", false], ["currency", "EUR", true]]),
  ].sort());
  const rows = file.record.claims.map((row) => JSON.stringify(row.claims)).sort();
  assert.deepEqual(rows, [JSON.stringify(["amount"]), JSON.stringify(["amount", "currency"])].sort());
});

// The published 0.23.0 packages in sealed-0230, which npm test installs first.
// Imported on first use, so the other tests run without that install.
let sealedOpener;
function sealedTools() {
  sealedOpener ??= import("./sealed-open.mjs").then(async (mod) => ({ mod, modules: await mod.loadSealed0230() }));
  return sealedOpener;
}
async function openSealed(file) {
  const { mod, modules } = await sealedTools();
  return mod.sealedPositiveProblems(file, modules);
}

test("each positive sealed object opens on its own to its plaintext, receipt hash and claims", async () => {
  assert.deepEqual(await openSealed(readSealed()), []);
});

test("the two positive plaintexts swapped fail the open check", async () => {
  const file = readSealed();
  const [first, second] = file.cases[0].expected.plaintexts;
  assert.equal(first.length, second.length, "the swap keeps both lengths");
  assert.notEqual(first, second);
  file.cases[0].expected.plaintexts = [second, first];
  assert.deepEqual(await openSealed(file), [
    "sealed[0] opens to other octets than expected.plaintexts[0]",
    "sealed[1] opens to other octets than expected.plaintexts[1]",
  ]);
});

test("one changed octet in one positive plaintext fails the open check", async () => {
  const file = readSealed();
  const plaintexts = file.cases[0].expected.plaintexts;
  const hex = plaintexts[1];
  const at = 2 * 100;
  const octet = (parseInt(hex.slice(at, at + 2), 16) ^ 0x01).toString(16).padStart(2, "0");
  plaintexts[1] = hex.slice(0, at) + octet + hex.slice(at + 2);
  assert.equal(plaintexts[1].length, hex.length);
  assert.deepEqual(await openSealed(file), ["sealed[1] opens to other octets than expected.plaintexts[1]"]);
});

test("a changed opened claim fails the open check", async () => {
  const file = readSealed();
  const claim = file.cases[0].expected.receipts[0].claims.find((item) => item.name === "amount");
  claim.value = `${claim.value}0`;
  assert.deepEqual(await openSealed(file), ["sealed[0] opens other claims than expected.receipts[0].claims"]);
});

test("a recipient key other than DeriveKeyPair of the seed label fails the open check", async () => {
  const file = readSealed();
  const key = file.recipient.privateKey;
  file.recipient.privateKey = (key[0] === "0" ? "1" : "0") + key.slice(1);
  assert.deepEqual(await openSealed(file), ["recipient privateKey is not DeriveKeyPair(ikm)"]);
});

// The issuer keys from the seeds keys.seeds names: RFC 8032 section 7.1
// test 1 for Ed25519, 0x01 repeated for ML-DSA-87.
function issuerPrivatePems() {
  const pem = (prefix, seed) =>
    createPrivateKey({ key: Buffer.from(prefix + seed, "hex"), format: "der", type: "pkcs8" }).export({ type: "pkcs8", format: "pem" }).toString();
  return {
    ed: pem("302e020100300506032b657004220420", "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
    pq: pem("3034020100300b060960864801650304031304228020", "01".repeat(32)),
  };
}

test("a sealed object whose header names its place but whose presentation is the other receipt fails the open check", async () => {
  const file = readSealed();
  const { modules } = await sealedTools();
  const { cose, disclosure } = modules;
  const order = file.record.receiptHashes;
  const positive = file.cases[0];
  // The second receipt's plaintext sealed for the first place, envelope signed by the record's pair.
  const out = await disclosure.sealEncrypt0({
    plaintext: new Uint8Array(Buffer.from(positive.expected.plaintexts[1], "hex")),
    recipientPublicKey: new Uint8Array(Buffer.from(file.recipient.publicKey, "hex")),
    kid: file.record.recipient,
    kemStatementHash: new Uint8Array(Buffer.from(file.recipient.kemStatementHash, "hex")),
    receiptHash: new Uint8Array(Buffer.from(order[0], "hex")),
    externalAad: new Uint8Array(Buffer.from(file.record.disclosureRecordHash, "hex")),
  });
  assert.equal(out.ok, true);
  const keys = issuerPrivatePems();
  assert.equal(file.record.pair.ed25519Spki, file.keys.issuer.ed25519Spki);
  assert.equal(file.record.pair.mlDsa87Spki, file.keys.issuer.mlDsa87Spki);
  const classic = cose.signCoseSign1(out.encrypt0, cose.pemSigner(keys.ed, file.keys.issuer.ed25519Spki), disclosure.CTY_SEALED_DISCLOSURE);
  const pq = cose.signPqCoseSign1(classic, cose.pemPqSigner(keys.pq, file.keys.issuer.mlDsa87Spki), disclosure.CTY_SEALED_DISCLOSURE);
  positive.sealed[0] = { hybrid: 1, receipt: { coseHex: Buffer.from(classic).toString("hex") }, pqCoseHex: Buffer.from(pq).toString("hex") };
  // Plaintext and claims follow the moved receipt, so only its hash is out of place.
  positive.expected.plaintexts[0] = positive.expected.plaintexts[1];
  positive.expected.receipts[0].claims = positive.expected.receipts[1].claims;
  assert.deepEqual(await openSealed(file), [`sealed[0] presents ${order[1]}, not record.receiptHashes[0]`]);
});

function readSealedV2() {
  return JSON.parse(readFileSync(path.join(dir, "sealed-v2.json"), "utf8"));
}

/**
 * Why a sealed-v2 reference block is not exactly the locked 0.25.0 packages
 * and the randomization note, or null.
 */
export function sealedV2ReferenceProblem(ref) {
  if (!isObject(ref)) return "reference block is not an object";
  if (!sameKeys(ref, ["packages", "signatures"])) return "reference members are not packages and signatures";
  if (ref.signatures !== SEALED_SIGNATURES_NOTE) return "reference signatures note differs";
  const names = Object.keys(SEALED_V2_PACKAGES);
  if (!isObject(ref.packages) || !sameKeys(ref.packages, names)) return "reference packages are not the locked ten";
  for (const name of names) {
    const pin = ref.packages[name];
    if (!isObject(pin) || !sameKeys(pin, ["integrity", "version"])) return `${name} pin members are not version and integrity`;
    if (pin.version !== SEALED_V2_PACKAGES[name]) return `${name} version is not ${SEALED_V2_PACKAGES[name]}`;
    if (typeof pin.integrity !== "string" || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(pin.integrity)) return `${name} integrity is not sha512`;
  }
  return null;
}

test("sealed-v2.json is the generator's JSON form", () => {
  const text = readFileSync(path.join(dir, "sealed-v2.json"), "utf8");
  assert.equal(text, JSON.stringify(JSON.parse(text), null, 2) + "\n");
});

test("sealed-v2 reference names every package of the sealed-0250 lockfile", () => {
  const file = readSealedV2();
  const lock = JSON.parse(readFileSync(path.join(dir, "sealed-0250", "package-lock.json"), "utf8"));
  assert.equal(file.format, "cedulon-verifier-vectors/sealed/2");
  assert.equal(sealedV2ReferenceProblem(file.reference), null);
  assert.deepEqual(lock.packages[""].dependencies, {
    "@cedulon/cose": "0.25.0",
    "@cedulon/disclosure-hpke": "0.25.0",
    "@cedulon/receipts": "0.25.0",
  });
  const lockedNames = Object.keys(lock.packages).filter((key) => key !== "").sort();
  assert.deepEqual(lockedNames, Object.keys(SEALED_V2_PACKAGES).map((name) => `node_modules/${name}`).sort());
  for (const [name, version] of Object.entries(SEALED_V2_PACKAGES)) {
    const locked = lock.packages[`node_modules/${name}`];
    assert.equal(locked.version, version, name);
    assert.equal(file.reference.packages[name].integrity, locked.integrity, name);
    assert.equal(locked.resolved, `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${version}.tgz`, name);
  }
});

test("sealed-v2 cases are the six of the design, in two groups", () => {
  const file = readSealedV2();
  assert.deepEqual(file.groups.map((group) => group.id), ["holder", "classic"]);
  assert.equal(file.groups[0].record.receiptHashes.length, 1);
  assert.equal(file.groups[1].record.receiptHashes.length, 1);
  assert.deepEqual(file.groups[0].cases.map((row) => [row.id, row.expected.code ?? null]), SEALED_V2_CASES.holder);
  assert.deepEqual(file.groups[1].cases.map((row) => [row.id, row.expected.code ?? null]), SEALED_V2_CASES.classic);
  for (const group of file.groups) {
    assert.equal(typeof group.note, "string", group.id);
    assert.deepEqual(group.heldReceiptHashes, group.record.receiptHashes, group.id);
    assert.equal(isHash(group.record.recipient), true, group.id);
    assert.equal(isHash(group.record.disclosureRecordHash), true, group.id);
    assert.equal(isHash(group.kemStatementHash), true, group.id);
    assert.deepEqual(group.record.claims.map((row) => row.receiptHash), group.record.receiptHashes, group.id);
    for (const row of group.cases) {
      assert.equal(typeof row.note, "string", row.id);
      assert.equal(row.sealed.length, 1, row.id);
      assert.equal(row.sealed[0].hybrid, 1, row.id);
      assert.equal(isHex(row.sealed[0].receipt.coseHex), true, row.id);
      assert.equal(isHex(row.sealed[0].pqCoseHex) && row.sealed[0].pqCoseHex !== "", true, row.id);
      if (row.expected.verdict === "opened") {
        assert.deepEqual(Object.keys(row.expected).sort(), ["plaintexts", "receipts", "verdict"], row.id);
        assert.equal(row.expected.receipts.length, 1, row.id);
        assert.equal(row.expected.receipts[0].receiptHash, group.record.receiptHashes[0], row.id);
        assert.equal(row.expected.plaintexts.length, 1, row.id);
        const octets = row.expected.plaintexts[0].length / 2;
        assert.equal(isHex(row.expected.plaintexts[0]), true, row.id);
        assert.equal(octets % 1024, 0, row.id);
        assert.equal(octets <= 14336, true, row.id);
        for (const claim of row.expected.receipts[0].claims) {
          assert.deepEqual(Object.keys(claim).sort(), ["disclosed", "key", "name", "value"], row.id);
        }
      } else {
        assert.deepEqual(Object.keys(row.expected).sort(), ["code", "verdict"], row.id);
        assert.equal(row.expected.verdict, "refused", row.id);
      }
    }
  }
  const holder = file.groups[0].cases[0].expected.receipts[0].claims;
  const classic = file.groups[1].cases[0].expected.receipts[0].claims;
  const amount = (claims) => claims.find((claim) => claim.name === "amount");
  const currency = (claims) => claims.find((claim) => claim.name === "currency");
  assert.deepEqual(amount(holder), { name: "amount", key: -70003, value: "1250", disclosed: true });
  assert.equal(currency(holder), undefined);
  assert.deepEqual(amount(classic), { name: "amount", key: -70003, value: "7", disclosed: false });
  assert.deepEqual(currency(classic), { name: "currency", key: -70004, value: "EUR", disclosed: true });
});

let sealedV2Opener;
function sealedV2Tools() {
  sealedV2Opener ??= import("./sealed-v2-open.mjs").then(async (mod) => ({ mod, modules: await mod.loadSealed0250() }));
  return sealedV2Opener;
}

test("each sealed-v2 case opens or refuses as the file records", async () => {
  const { mod, modules } = await sealedV2Tools();
  assert.deepEqual(await mod.sealedV2Problems(readSealedV2(), modules), []);
});

// hpke-pq-05-a6.txt: its notice, one blank line, then the A.6 copy from the heading on.
function readA6Parts() {
  const text = readFileSync(path.join(dir, "hpke-pq-05-a6.txt"), "utf8").replace(/\r\n/g, "\n");
  const heading = "\n\nA.6.  MLKEM1024-P384, HKDF-SHA384, AES-256-GCM\n";
  const at = text.indexOf(heading);
  assert.notEqual(at, -1, "the A.6 heading follows the notice and a blank line");
  assert.equal(text.indexOf(heading, at + 1), -1, "one A.6 heading");
  return { notice: text.slice(0, at), copy: text.slice(at + 2) };
}

test("hpke-pq-05-a6.txt opens with the source block and license sealed-v1.json gives its A.6 copy", () => {
  const source = readSealed().kat.source;
  assert.deepEqual(Object.keys(source), [
    "document", "title", "appendix", "authors", "date", "url", "textSha256", "lines", "suite", "checked", "license",
  ]);
  const expected = [
    `document: ${source.document}`,
    `title: ${source.title}`,
    `appendix: ${source.appendix}`,
    `authors: ${source.authors.join("; ")}`,
    `date: ${source.date}`,
    `url: ${source.url}`,
    `textSha256: ${source.textSha256}`,
    `lines: ${source.lines}`,
    `suite: ${Object.entries(source.suite).map(([name, value]) => `${name} ${value}`).join(", ")}`,
    `checked: ${source.checked}`,
    ...source.license,
  ];
  // One paragraph per member, then one per license line; a wrapped line
  // continues on the next, indented two spaces.
  const paragraphs = readA6Parts().notice.split("\n\n").map((paragraph) => {
    const [first, ...rest] = paragraph.split("\n");
    assert.match(first, /^\S/);
    for (const line of rest) assert.match(line, /^  \S/);
    return [first, ...rest.map((line) => line.slice(2))].join(" ");
  });
  assert.deepEqual(paragraphs, expected);
});

const HYBRID_RECORD_PACKAGES = [
  "@cedulon/core",
  "@cedulon/cose",
  "@cedulon/receipts",
  "@cedulon/audit",
  "@cedulon/checkpoint",
  "@cedulon/effect-extract",
  "@cedulon/manifest",
  "@cedulon/x402-adapter",
];
const HYBRID_RECORD_COUNTS = {
  "dispute-opening": 13,
  "recipient-retention": 11,
  "rail-extract": 13,
  "effect-extract": 11,
  manifest: 11,
  "decision-record": 11,
  inclusion: 11,
  countersign: 11,
  "blinded-holder": 16,
  dispute: 8,
};

function readHybridRecords() {
  return JSON.parse(readFileSync(path.join(dir, "hybrid-records-v1.json"), "utf8"));
}

// The hybrid-records reference names the published @cedulon/*@0.24.0 packages.
// referenceProblem stays the erasure check: exactly the published three.
test("hybrid-records-v1.json is the published 116-case file", () => {
  const text = readFileSync(path.join(dir, "hybrid-records-v1.json"), "utf8");
  assert.equal(text, JSON.stringify(JSON.parse(text), null, 2) + "\n");
  const file = JSON.parse(text);
  assert.equal(file.format, "cedulon-verifier-vectors/hybrid-records/1");
  const ref = file.reference;
  assert.equal(referenceProblem(ref), "reference members are not packages and signatures");
  assert.equal(ref.commit, "80313fe54f37b002109b13984d3842a8d8641045");
  assert.equal(ref.status, "published");
  assert.equal(ref.mode, "registry");
  assert.match(ref.note, /@cedulon\/\*@0\.24\.0/);
  assert.match(ref.note, /npm registry/);
  assert.match(ref.note, /package-lock\.json/);
  assert.doesNotMatch(ref.note, /V4 is not closed/);
  assert.equal(ref.signatures, SIGNATURES_NOTE);
  const lock = JSON.parse(readFileSync(path.join(dir, "hybrid-records-0240", "package-lock.json"), "utf8"));
  assert.deepEqual(Object.keys(ref.packages), HYBRID_RECORD_PACKAGES);
  for (const name of HYBRID_RECORD_PACKAGES) {
    const locked = lock.packages[`node_modules/${name}`];
    assert.equal(ref.packages[name].version, "0.24.0", name);
    assert.match(ref.packages[name].integrity, /^sha512-[A-Za-z0-9+/]+={0,2}$/, name);
    assert.equal(ref.packages[name].integrity, locked.integrity, name);
    assert.equal(locked.version, "0.24.0", name);
    assert.equal(locked.resolved.startsWith("https://registry.npmjs.org/@cedulon/"), true, name);
  }
  assert.equal(file.cases.length, 116);
  const ids = new Set();
  const counts = {};
  for (const row of file.cases) {
    assert.equal(ids.has(row.id), false, row.id);
    ids.add(row.id);
    assert.equal(row.id, `${row.kind}/${row.id.slice(row.kind.length + 1)}`);
    assert.equal(Object.hasOwn(HYBRID_RECORD_COUNTS, row.kind), true, row.kind);
    counts[row.kind] = (counts[row.kind] ?? 0) + 1;
    assert.equal(["erasure-record", "disclosure-record", "sealed", "pins"].includes(row.kind), false, row.id);
  }
  assert.deepEqual(counts, HYBRID_RECORD_COUNTS);
  const byId = Object.fromEntries(file.cases.map((row) => [row.id, row]));
  assert.equal(byId["dispute-opening/neg-parties-unsorted"].expected.detail, "");
  assert.equal(byId["dispute-opening/neg-opener"].expected.detail, "");
  assert.equal(byId["dispute-opening/neg-claims"].expected.verdict, "accepted");
  assert.equal(byId["rail-extract/neg-claims"].expected.verdict, "refused");
  assert.equal(byId["rail-extract/neg-claims"].expected.code, "pq-suite-mismatch");
  assert.equal(byId["rail-extract/neg-claims"].expected.detail, "payload");
  const claims = byId["dispute/claims-exceed"].expected;
  assert.equal(claims.ok, false);
  assert.equal(claims.guarantee, "unconditional");
  assert.equal(Object.hasOwn(claims, "refused"), false);
  assert.deepEqual(claims.findings, ["recipient-claims-exceed-check"]);
  assert.deepEqual(claims.warnings, []);
  const positive = byId["dispute/positive"].expected;
  assert.deepEqual(Object.keys(positive).sort(), ["findings", "guarantee", "ok", "warnings"]);
  assert.equal(positive.ok, true);
  assert.equal(positive.guarantee, "unconditional");
  assert.deepEqual(positive.findings, []);
  assert.deepEqual(positive.warnings, []);
});

test("the A.6 block is the copy hpke-pq-05-a6.txt holds", () => {
  const file = readSealed();
  const flat = readA6Parts().copy.replace(/\s+/g, "");
  const kat = file.kat;
  assert.deepEqual(Object.keys(kat), ["source", "setup", "encryptions", "exports"]);
  assert.equal(kat.source.document, "draft-ietf-hpke-pq-05");
  assert.equal(kat.source.url, "https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt");
  assert.equal(kat.source.license.some((line) => line.startsWith("Redistribution and use in source and binary forms")), true);
  assert.equal(kat.encryptions.length, 10);
  assert.equal(kat.exports.length, 5);
  let at = 0;
  const entries = [
    ...Object.entries(kat.setup),
    ...kat.encryptions.flatMap((item) => Object.entries(item)),
    ...kat.exports.flatMap((item) => Object.entries(item)),
  ];
  for (const [name, value] of entries) {
    const needle = `${name.replace(/\s+/g, "")}:${value}`;
    const found = flat.indexOf(needle, at);
    assert.notEqual(found, -1, `${name} ${String(value).slice(0, 16)} is not in the copy in order`);
    at = found + needle.length;
  }
  assert.equal(kat.setup.kem_id, 81);
  assert.equal(kat.setup.pkRm.length, 3330);
  assert.equal(kat.setup.enc.length, 3330);
});
