import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadVerdicts, verdictDiffs } from "./erasure-verdicts.mjs";

const dir = path.dirname(fileURLToPath(import.meta.url));
const PUBLISHED = ["@cedulon/cose", "@cedulon/core", "@cedulon/receipts"];

function vectorNames() {
  return readdirSync(dir)
    .filter((name) => name.endsWith("-v1.json"))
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
