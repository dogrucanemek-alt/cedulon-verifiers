// Outside the default vector test. --published and --local compare the cases
// already in hybrid-records-v1.json: each id, kind, and expected result. They
// do not build an independent inventory, do not rewrite that file, and do not
// require signature bytes to match. The published install reproduces all 116
// cases when vectors/hybrid-records-0240/node_modules is present, and is
// skipped when that install is absent. --local checks a prepared tree when
// that tree is installed, and reports that it is not installed otherwise.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));
const NAMES = [
  "@cedulon/audit",
  "@cedulon/checkpoint",
  "@cedulon/core",
  "@cedulon/cose",
  "@cedulon/effect-extract",
  "@cedulon/manifest",
  "@cedulon/receipts",
  "@cedulon/x402-adapter",
];

function run(args) {
  return spawnSync(process.execPath, ["generate-hybrid-records.mjs", ...args], {
    cwd: dir,
    encoding: "utf8",
  });
}

test("the two provenance files pin the eight packages apart", () => {
  const local = JSON.parse(readFileSync(path.join(dir, "hybrid-records-local", "package.json"), "utf8"));
  const published = JSON.parse(readFileSync(path.join(dir, "hybrid-records-0240", "package.json"), "utf8"));
  const lock = JSON.parse(readFileSync(path.join(dir, "hybrid-records-0240", "package-lock.json"), "utf8"));
  const records = JSON.parse(readFileSync(path.join(dir, "hybrid-records-v1.json"), "utf8"));
  assert.deepEqual(Object.keys(local.dependencies).sort(), [...NAMES].sort());
  assert.deepEqual(Object.keys(published.dependencies).sort(), [...NAMES].sort());
  assert.equal(records.reference.status, "published");
  assert.equal(records.reference.mode, "registry");
  assert.match(records.reference.note, /@cedulon\/\*@0\.24\.0/);
  assert.match(records.reference.note, /npm registry/);
  for (const name of NAMES) {
    const locked = lock.packages[`node_modules/${name}`];
    assert.equal(local.dependencies[name].startsWith("file:./packed/"), true, name);
    assert.equal(local.dependencies[name].includes("0.24.0"), false, name);
    assert.equal(published.dependencies[name], "0.24.0", name);
    assert.equal(records.reference.packages[name].version, "0.24.0", name);
    assert.equal(records.reference.packages[name].integrity, locked.integrity, name);
    assert.equal(locked.version, "0.24.0", name);
    assert.equal(locked.resolved.startsWith("https://registry.npmjs.org/@cedulon/"), true, name);
  }
  assert.match(local.description, /not the published registry/);
  assert.match(local.description, /prepared tree/);
  assert.match(published.description, /npm registry/);
  assert.equal(/not on the registry|V4 is not closed|npm ci fails/.test(published.description), false);
});

const publishedInstall = path.join(dir, "hybrid-records-0240", "node_modules", "@cedulon", "cose", "package.json");

test(
  "the published install reproduces all 116 cases",
  {
    skip: existsSync(publishedInstall) ? false : "vectors/hybrid-records-0240/node_modules is absent",
  },
  () => {
    const result = run(["--published"]);
    assert.equal(result.status, 0, `${result.stderr}\n${result.stdout}`);
    assert.match(result.stdout, /checked 116 cases, 0 mismatches/);
  },
);

test("a local install is checked when present and reported absent otherwise", () => {
  const local = path.join(dir, "hybrid-records-local", "node_modules", "@cedulon", "cose", "package.json");
  const result = run(["--local"]);
  if (!existsSync(local)) {
    assert.notEqual(result.status, 0);
    assert.match(`${result.stderr}\n${result.stdout}`, /not installed/);
    return;
  }
  assert.equal(result.status, 0, `${result.stderr}\n${result.stdout}`);
  assert.match(result.stdout, /checked 116 cases, 0 mismatches/);
});

test("from-interop refuses to replace a published reference", () => {
  const target = path.join(dir, "hybrid-records-v1.json");
  const before = readFileSync(target);
  const missing = path.join(dir, "missing-interop-dir");
  const named = run(["--from-interop", missing, "--out", target]);
  assert.notEqual(named.status, 0);
  assert.match(`${named.stderr}\n${named.stdout}`, /published/);
  assert.deepEqual(readFileSync(target), before);
  const implicit = run(["--from-interop", missing, "--write"]);
  assert.notEqual(implicit.status, 0);
  assert.match(`${implicit.stderr}\n${implicit.stdout}`, /published/);
  assert.deepEqual(readFileSync(target), before);
});

test("from-interop does not write without an explicit output", () => {
  const target = path.join(dir, "hybrid-records-v1.json");
  const before = readFileSync(target);
  const result = run(["--from-interop", path.join(dir, "missing-interop-dir")]);
  assert.notEqual(result.status, 0);
  assert.match(`${result.stderr}\n${result.stdout}`, /--out|--write/);
  assert.deepEqual(readFileSync(target), before);
});

test(
  "a prepared root matches case ids, kinds and expected results",
  { skip: !process.env.CEDULON_HYBRID_RECORDS_ROOT },
  () => {
    const result = run(["--check", "--root", process.env.CEDULON_HYBRID_RECORDS_ROOT]);
    assert.equal(result.status, 0, `${result.stderr}\n${result.stdout}`);
    assert.match(result.stdout, /checked 116 cases, 0 mismatches/);
  },
);
