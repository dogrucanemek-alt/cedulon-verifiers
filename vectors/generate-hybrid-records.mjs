// Generates vectors/hybrid-records-v1.json from interop/pq/v2, or checks that
// file against an installed reference. It does not rewrite any other vector.
//
// The file's reference is the published @cedulon/*@0.24.0 packages from the
// npm registry. Each package's version and integrity are the values in
// vectors/hybrid-records-0240/package-lock.json. The cases were written from
// Cedulon commit 80313fe54f37b002109b13984d3842a8d8641045 and were not
// regenerated.
//
//   node generate-hybrid-records.mjs --from-interop <interop/pq/v2> (--out <path> | --write) [--pack-root <cedulon checkout>]
//   node generate-hybrid-records.mjs --check --root <dir whose node_modules has the eight packages>
//   node generate-hybrid-records.mjs --local
//   node generate-hybrid-records.mjs --published
//
// --published reads vectors/hybrid-records-0240 and compares the cases already
// in hybrid-records-v1.json: each case's id, kind, and expected result. It
// does not build an independent inventory from the packages. --local reads
// vectors/hybrid-records-local and checks a prepared tree packed from that
// commit, whose manifests say 0.23.0, the same way. ML-DSA-87 signing is
// hedged, so signature bytes are not required to match.
// --from-interop writes only to --out <path>, or to hybrid-records-v1.json
// when --write is set. It refuses to replace a file whose reference.status
// is "published".
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, "hybrid-records-v1.json");
const COMMIT = "80313fe54f37b002109b13984d3842a8d8641045";
const SIGNATURES = "ML-DSA-87 signing is hedged, so regenerating changes signature bytes and not the verdicts";
const PACKAGES = [
  "@cedulon/core",
  "@cedulon/cose",
  "@cedulon/receipts",
  "@cedulon/audit",
  "@cedulon/checkpoint",
  "@cedulon/effect-extract",
  "@cedulon/manifest",
  "@cedulon/x402-adapter",
];
const STANDARD = [
  "positive",
  "node-positive",
  "neg-pq-absent",
  "neg-pq-empty",
  "neg-legacy",
  "neg-pq-signature",
  "neg-content-type",
  "neg-pair-digest",
  "neg-unpinned-pair",
  "neg-mixed-pair",
  "neg-claims",
];
const FILES = {
  "dispute-opening": [...STANDARD, "neg-parties-unsorted", "neg-opener"],
  "recipient-retention": [...STANDARD],
  "rail-extract": [...STANDARD, "neg-signature-removed", "neg-payload"],
  "effect-extract": [...STANDARD],
  manifest: [...STANDARD],
  "decision-record": [...STANDARD],
  inclusion: [...STANDARD],
  countersign: [...STANDARD],
  "blinded-holder": [
    ...STANDARD,
    "neg-classic-holder",
    "neg-holder-in-cnf",
    "neg-holder-key",
    "neg-holder-absent",
    "neg-holder-on-wrapper",
  ],
  dispute: [
    "claims-exceed",
    "neg-opening-hash",
    "neg-opening-stripped",
    "neg-recipient",
    "neg-retention-hash",
    "neg-retention-signer",
    "no-retention",
    "positive",
  ],
};
const EXCLUDED = new Set(["erasure-record", "disclosure-record", "sealed", "pins"]);

function fail(message) {
  console.error(message);
  process.exit(1);
}

function arg(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

function has(name) {
  return process.argv.includes(name);
}

function readJson(file) {
  return JSON.parse(readFileSync(file, "utf8"));
}

function npmCli() {
  const candidates = [
    path.join(path.dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js"),
    path.join(process.env.ProgramFiles ?? "", "nodejs", "node_modules", "npm", "bin", "npm-cli.js"),
  ];
  for (const candidate of candidates) {
    if (candidate && existsSync(candidate)) return candidate;
  }
  fail("npm-cli.js was not found next to node or under Program Files");
}

function integrityOf(file) {
  const digest = createHash("sha512").update(readFileSync(file)).digest("base64");
  return `sha512-${digest}`;
}

function packPackages(root) {
  const dest = path.join(tmpdir(), `cedulon-v4-pack-${process.pid}`);
  mkdirSync(dest, { recursive: true });
  const packages = {};
  for (const name of PACKAGES) {
    const dir = path.join(root, "packages", name.slice("@cedulon/".length));
    const manifest = readJson(path.join(dir, "package.json"));
    if (manifest.name !== name) fail(`${dir} is ${manifest.name}`);
    const packed = execFileSync(process.execPath, [npmCli(), "pack", "--pack-destination", dest, "--json"], {
      cwd: dir,
      encoding: "utf8",
    });
    const info = JSON.parse(packed)[0];
    const tarball = path.join(dest, info.filename);
    packages[name] = { version: manifest.version, integrity: integrityOf(tarball) };
  }
  return packages;
}

function manifestVersions(root) {
  const packages = {};
  for (const name of PACKAGES) {
    const manifest = readJson(path.join(root, "node_modules", ...name.split("/"), "package.json"));
    packages[name] = { version: manifest.version, integrity: null };
  }
  return packages;
}

function loadPins(dir) {
  const pins = {};
  for (const name of readdirSync(path.join(dir, "pins")).filter((n) => n.endsWith(".json")).sort()) {
    const pin = readJson(path.join(dir, "pins", name));
    if (typeof pin.ed25519SpkiPem !== "string" || typeof pin.mlDsa87SpkiPem !== "string") {
      fail(`pin ${name} is not a pair`);
    }
    pins[name.slice(0, -5)] = { ed25519SpkiPem: pin.ed25519SpkiPem, mlDsa87SpkiPem: pin.mlDsa87SpkiPem };
  }
  return pins;
}

function collect(interop) {
  const cases = [];
  const seen = new Set();
  for (const [kind, names] of Object.entries(FILES)) {
    const dir = path.join(interop, kind);
    const present = new Set(readdirSync(dir).filter((n) => n.endsWith(".json")).map((n) => n.slice(0, -5)));
    if (present.size !== names.length || names.some((n) => !present.has(n))) {
      fail(`${kind} files are ${[...present].sort().join(", ")}`);
    }
    for (const name of names) {
      const file = readJson(path.join(dir, `${name}.json`));
      if (file.record !== kind) fail(`${kind}/${name} record is ${file.record}`);
      if (!file.expected || typeof file.expected !== "object") fail(`${kind}/${name} has no expected object`);
      const id = `${kind}/${name}`;
      if (seen.has(id)) fail(`duplicate ${id}`);
      seen.add(id);
      cases.push({
        id,
        kind,
        verify: file.verify,
        evidence: file.input.evidence,
        caller: file.input.caller,
        expected: file.expected,
      });
    }
  }
  if (cases.length !== 116) fail(`expected 116 cases, got ${cases.length}`);
  for (const name of readdirSync(interop, { withFileTypes: true })) {
    if (!name.isDirectory() || EXCLUDED.has(name.name) || FILES[name.name]) continue;
    fail(`unexpected interop directory ${name.name}`);
  }
  return cases;
}

const PUBLISHED_NOTE = "The eight packages are @cedulon/*@0.24.0 from the npm registry. Each version and integrity is the value in vectors/hybrid-records-0240/package-lock.json. The cases were written from the commit above and were not regenerated.";

function referenceBlock(packages, mode) {
  const published = mode === "registry";
  return {
    commit: COMMIT,
    status: published ? "published" : "local",
    mode,
    note: published
      ? PUBLISHED_NOTE
      : "These packages were packed for a prepared-tree check. Their manifests say 0.23.0. They are not the published registry packages. The committed reference is @cedulon/*@0.24.0 from the npm registry.",
    packages,
    signatures: SIGNATURES,
  };
}

function writeFromInterop(interop, packRoot, outFile) {
  const packages = packRoot ? packPackages(packRoot) : manifestVersions(interop);
  const doc = {
    format: "cedulon-verifier-vectors/hybrid-records/1",
    reference: referenceBlock(packages, packRoot ? "local-tarball" : "unpacked"),
    pins: loadPins(interop),
    cases: collect(interop),
  };
  writeFileSync(outFile, `${JSON.stringify(doc, null, 2)}\n`);
  console.log(`wrote ${doc.cases.length} cases`);
}

function chosenOutput() {
  const out = arg("--out");
  if (out !== undefined) {
    if (!out || out.startsWith("-")) fail("--out needs a path");
    return path.resolve(out);
  }
  if (has("--write")) return OUT;
  return undefined;
}

function publishedReference(file) {
  if (!existsSync(file)) return false;
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return false;
  }
  return parsed?.reference?.status === "published";
}

async function importRoot(root) {
  const base = path.join(root, "node_modules");
  const load = (name) => import(pathToFileURL(path.join(base, ...name.split("/"), "dist", "index.js")).href);
  const core = await load("@cedulon/core");
  const cose = await load("@cedulon/cose");
  const receipts = await load("@cedulon/receipts");
  const audit = await load("@cedulon/audit");
  const checkpoint = await load("@cedulon/checkpoint");
  const effect = await load("@cedulon/effect-extract");
  const manifest = await load("@cedulon/manifest");
  const rail = await load("@cedulon/x402-adapter");
  return { core, cose, receipts, audit, checkpoint, effect, manifest, rail };
}

function policyFrom(spec, pins, createHybridPolicy) {
  if (spec === undefined) return undefined;
  const pairs = spec.pins.map((name) => {
    const pin = pins[name];
    if (!pin) throw new Error(`unknown pin ${name}`);
    return { ed25519Spki: pin.ed25519SpkiPem, mlDsa87Spki: pin.mlDsa87SpkiPem };
  });
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: spec.issuerId,
    receiptPairs: pairs,
    checkpointPairs: pairs,
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function singleForm(result) {
  if (result.ok) return { verdict: "accepted" };
  const out = { verdict: "refused", code: result.code };
  if (Object.hasOwn(result, "detail")) out.detail = result.detail;
  return out;
}

function reportForm(report) {
  const out = { ok: report.ok, guarantee: report.guarantee };
  if (Object.hasOwn(report, "refused")) out.refused = report.refused;
  out.findings = report.findings.map((f) => f.code);
  out.warnings = report.warnings.map((w) => w.code);
  return out;
}

function stable(value) {
  if (Array.isArray(value)) return value.map(stable);
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = stable(value[key]);
    return out;
  }
  return value;
}

function project(expected) {
  const base = expected.verdict
    ? expected
    : {
        ok: expected.ok,
        guarantee: expected.guarantee,
        ...(Object.hasOwn(expected, "refused") ? { refused: expected.refused } : {}),
        findings: [...expected.findings].sort(),
        warnings: [...expected.warnings].sort(),
      };
  return stable(base);
}

// Compares the cases already in hybrid-records-v1.json. Each case's kind
// selects the call, and the comparison is that case's expected result. The
// case id is the name printed when the result differs. This does not build an
// independent inventory of ids, kinds, or results from the packages.
async function checkAgainst(root) {
  const api = await importRoot(root);
  const file = readJson(OUT);
  const pins = file.pins;
  const { createHybridPolicy } = api.cose;
  let mismatches = 0;
  for (const row of file.cases) {
    const caller = row.caller;
    const evidence = row.evidence;
    const policy = (spec) => policyFrom(spec, pins, createHybridPolicy);
    let got;
    switch (row.kind) {
      case "dispute-opening": {
        const roots = {};
        for (const name of ["issuer", "payee", "arbiter"]) {
          if (caller.roots[name]) roots[name] = policy(caller.roots[name]);
        }
        got = singleForm(api.receipts.verifyHybridDisputeOpening(evidence.opening, roots, caller.heldReceiptHashes));
        break;
      }
      case "recipient-retention":
        got = singleForm(
          api.receipts.verifyHybridRecipientRetention(evidence.statement, evidence.disclosure, policy(caller.recipientPolicy)),
        );
        break;
      case "rail-extract":
        got = singleForm(api.rail.verifyHybridRailExtract(evidence.extract, policy(caller.policy)));
        break;
      case "effect-extract":
        got = singleForm(api.effect.verifyHybridEffectExtract(evidence.extract, policy(caller.policy)));
        break;
      case "manifest":
        got = singleForm(api.manifest.verifyHybridManifest(evidence.manifest, policy(caller.policy)));
        break;
      case "decision-record":
        got = singleForm(api.core.verifyHybridDecisionRecord(evidence.record, policy(caller.policy)));
        break;
      case "inclusion":
        got = singleForm(api.checkpoint.verifyHybridInclusionEnvelope(evidence.receipt, policy(caller.policy)));
        break;
      case "countersign":
        got = singleForm(api.receipts.verifyHybridCounterSignature(evidence.receipt, policy(caller.policy)));
        break;
      case "blinded-holder":
        got = singleForm(api.receipts.verifyHybridHolderPresentation(evidence.presentation, policy(caller.policy), caller.aud));
        break;
      case "dispute": {
        const trust = {
          roots: {},
          policy: policy(caller.policy),
        };
        for (const name of ["issuer", "payee", "arbiter"]) {
          if (caller.roots?.[name]) trust.roots[name] = policy(caller.roots[name]);
        }
        if (caller.recipientPolicy) trust.recipientPolicy = policy(caller.recipientPolicy);
        const input = {
          opening: evidence.opening,
          disclosure: evidence.disclosure,
          heldReceiptHashes: caller.heldReceiptHashes,
        };
        if (Object.hasOwn(evidence, "retention")) input.retention = evidence.retention;
        got = reportForm(api.audit.verifyDisputeHybrid(input, trust));
        break;
      }
      default:
        fail(`unknown kind ${row.kind}`);
    }
    if (row.kind === "decision-record" && got === undefined) fail("decision import");
    const left = JSON.stringify(project(got));
    const right = JSON.stringify(project(row.expected));
    if (left !== right) {
      mismatches += 1;
      console.error(`${row.id}\n  got ${left}\n  want ${right}`);
    }
  }
  if (mismatches !== 0) fail(`${mismatches} mismatches`);
  console.log(`checked ${file.cases.length} cases, 0 mismatches`);
}

const mode = has("--check") ? "check" : has("--local") ? "local" : has("--published") ? "published" : has("--from-interop") ? "write" : "";
if (!mode) {
  fail("usage: node generate-hybrid-records.mjs --from-interop <dir> (--out <path> | --write) [--pack-root <dir>] | --check --root <dir> | --local | --published");
}

if (mode === "write") {
  const outFile = chosenOutput();
  if (!outFile) fail("--from-interop requires --out <path> or --write");
  if (publishedReference(outFile)) fail(`refusing to replace ${outFile}: its reference is published`);
  const interop = arg("--from-interop");
  if (!interop || !existsSync(interop)) fail("--from-interop directory is missing");
  const packRoot = arg("--pack-root");
  writeFromInterop(path.resolve(interop), packRoot ? path.resolve(packRoot) : undefined, outFile);
} else if (mode === "check") {
  const root = arg("--root");
  if (!root) fail("--check needs --root");
  await checkAgainst(path.resolve(root));
} else {
  const dir = path.join(HERE, mode === "local" ? "hybrid-records-local" : "hybrid-records-0240");
  if (!existsSync(path.join(dir, "node_modules", "@cedulon", "cose", "package.json"))) {
    fail(`${path.relative(HERE, dir)} is not installed. Local mode checks a prepared tree. Published mode checks @cedulon/*@0.24.0 from the npm registry.`);
  }
  await checkAgainst(dir);
}
