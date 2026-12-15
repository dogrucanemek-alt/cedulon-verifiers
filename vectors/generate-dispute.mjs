// Generates dispute-v1.json from the published Cedulon 0.23.0 packages.
// Those packages are installed under vectors/dispute-0230 and are never
// resolved from vectors/package.json. ML-DSA-87 signing is hedged, so
// regenerating changes the disclosure signature bytes but not the case ids
// or the expected results.
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const OPENING = {
  disputeId: -70601,
  receiptHashes: -70602,
  opener: -70603,
  parties: -70604,
  claims: -70605,
  checks: -70606,
};
const ED_PKCS8 = "302e020100300506032b657004220420";
const MLDSA87_SEED_PKCS8 = "3034020100300b060960864801650304031304228020";
const DISPUTE_ID = "dispute-1";
const CREATED_MS = 1700000000000;
const UNTIL_MS = 1700086400000;
const HERE = path.dirname(fileURLToPath(import.meta.url));
const INSTALL = path.join(HERE, "dispute-0230");
const PUBLISHED = [
  "@cedulon/core",
  "@cedulon/cose",
  "@cedulon/receipts",
  "@cedulon/audit",
  "@cedulon/checkpoint",
  "@cedulon/effect-extract",
  "@cedulon/manifest",
  "@cedulon/x402-adapter",
];

if (process.argv.length > 2) {
  console.error("usage: node generate-dispute.mjs");
  process.exit(1);
}

function insideInstall(file) {
  const rel = path.relative(path.join(INSTALL, "node_modules"), path.resolve(file));
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`${file} resolved outside the isolated install`);
  }
  return path.resolve(file);
}

function readPublished() {
  const lockPath = path.join(INSTALL, "package-lock.json");
  if (!existsSync(lockPath)) {
    throw new Error("vectors/dispute-0230 is not installed; run npm ci in that directory");
  }
  const lock = JSON.parse(readFileSync(lockPath, "utf8"));
  const lockedNames = Object.keys(lock.packages ?? {})
    .filter((key) => key.startsWith("node_modules/@cedulon/"))
    .map((key) => key.slice("node_modules/".length))
    .sort();
  const wantNames = [...PUBLISHED].sort();
  if (lockedNames.length !== wantNames.length || lockedNames.some((name, i) => name !== wantNames[i])) {
    throw new Error(`vectors/dispute-0230 pins ${lockedNames.join(", ") || "no Cedulon packages"}`);
  }
  const packages = {};
  for (const name of PUBLISHED) {
    const entry = lock.packages?.[`node_modules/${name}`];
    if (!entry || entry.version !== "0.23.0") {
      throw new Error(`${name} is not pinned to 0.23.0 in vectors/dispute-0230/package-lock.json`);
    }
    if (typeof entry.integrity !== "string" || !entry.integrity.startsWith("sha512-")) {
      throw new Error(`${name} has no registry integrity`);
    }
    if (typeof entry.resolved !== "string" || !entry.resolved.startsWith("https://registry.npmjs.org/@cedulon/")) {
      throw new Error(`${name} is not resolved from the npm registry`);
    }
    const manifestPath = path.join(INSTALL, "node_modules", ...name.split("/"), "package.json");
    if (!existsSync(manifestPath)) {
      throw new Error(`${name} is not installed under vectors/dispute-0230; run npm ci there`);
    }
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    if (manifest.version !== "0.23.0") throw new Error(`${name} installed version is ${manifest.version}`);
    packages[name] = { version: entry.version, integrity: entry.integrity };
  }
  return packages;
}

// Node's bare-specifier walk from `fromFile`, for this install's exports map.
function resolveBare(fromFile, specifier) {
  let dir = path.dirname(path.resolve(fromFile));
  const root = path.parse(dir).root;
  for (;;) {
    const pkgDir = path.join(dir, "node_modules", ...specifier.split("/"));
    const manifestPath = path.join(pkgDir, "package.json");
    if (existsSync(manifestPath)) {
      const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
      const imported = manifest.exports?.["."]?.import;
      if (typeof imported !== "string") throw new Error(`${specifier} exports are not a single import entry`);
      return insideInstall(path.resolve(pkgDir, imported));
    }
    if (dir === root) break;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error(`cannot resolve ${specifier} from ${fromFile}`);
}

const published = readPublished();
const installedCose = insideInstall(path.join(INSTALL, "node_modules", "@cedulon", "cose", "dist", "index.js"));
const coseFromReceipts = resolveBare(
  path.join(INSTALL, "node_modules", "@cedulon", "receipts", "dist", "index.js"),
  "@cedulon/cose",
);
const coseFromAudit = resolveBare(
  path.join(INSTALL, "node_modules", "@cedulon", "audit", "dist", "index.js"),
  "@cedulon/cose",
);
if (coseFromReceipts !== installedCose || coseFromAudit !== installedCose) {
  throw new Error("createHybridPolicy is not the @cedulon/cose copy @cedulon/receipts and @cedulon/audit resolve");
}
// receipts and audit resolve the one installed @cedulon/cose (checked above),
// so createHybridPolicy below is the copy their verifiers check against.
const cose = await import(pathToFileURL(installedCose).href);
const receipts = await import(
  pathToFileURL(insideInstall(path.join(INSTALL, "node_modules", "@cedulon", "receipts", "dist", "index.js"))).href
);
const audit = await import(
  pathToFileURL(insideInstall(path.join(INSTALL, "node_modules", "@cedulon", "audit", "dist", "index.js"))).href
);
if (cose.CTY_DISPUTE_OPENING !== "application/cedulon-dispute-opening") {
  throw new Error("the isolated @cedulon/cose does not name the dispute opening content type");
}
if (cose.CTY_DISCLOSURE_RECORD !== "application/cedulon-disclosure-record") {
  throw new Error("the isolated @cedulon/cose does not name the disclosure content type");
}
if (cose.CTY_RECIPIENT_RETENTION !== "application/cedulon-recipient-retention") {
  throw new Error("the isolated @cedulon/cose does not name the retention content type");
}
if (typeof cose.createHybridPolicy !== "function" || typeof cose.CBOR_MAX_BYTES !== "number") {
  throw new Error("the isolated @cedulon/cose does not export createHybridPolicy and CBOR_MAX_BYTES");
}
const {
  cborMap,
  encodeCbor,
  signCoseSign1,
  decodeCoseSign1,
  createHybridPolicy,
  pemSigner,
  pemPqSigner,
  CTY_DISPUTE_OPENING,
  CBOR_MAX_BYTES,
} = cose;
const {
  keyThumbprint,
  signDisputeOpening,
  signDisputeOpeningUnchecked,
  verifyDisputeOpening,
  signDisclosureRecord,
  signDisclosureRecordUnchecked,
  verifyDisclosureRecord,
  disputeOpeningHash,
  disclosureRecordHash,
  signRecipientRetention,
} = receipts;
const { verifyDispute } = audit;

function edFromSeed(seedHex) {
  const privateKey = createPrivateKey({ key: Buffer.from(ED_PKCS8 + seedHex, "hex"), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}
function mldsaFromSeed(seedHex) {
  const privateKey = createPrivateKey({
    key: Buffer.from(MLDSA87_SEED_PKCS8 + seedHex, "hex"),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = createPublicKey(privateKey);
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

const ISSUER = edFromSeed("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
const OTHER = edFromSeed("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
const PQ = mldsaFromSeed("01".repeat(32));
const issuerThumb = keyThumbprint(ISSUER.publicPem);
const otherThumb = keyThumbprint(OTHER.publicPem);
const issuerSigner = pemSigner(ISSUER.privatePem, ISSUER.publicPem);
const otherSigner = pemSigner(OTHER.privatePem, OTHER.publicPem);
const pqSigner = pemPqSigner(PQ.privatePem, PQ.publicPem);

const POLICY_CONFIG = {
  mode: "hybrid",
  issuerId: "vectors",
  receiptPairs: [{ ed25519Spki: ISSUER.publicPem, mlDsa87Spki: PQ.publicPem }],
  checkpointPairs: [{ ed25519Spki: ISSUER.publicPem, mlDsa87Spki: PQ.publicPem }],
};
const created = createHybridPolicy(structuredClone(POLICY_CONFIG));
if (!created.ok) throw new Error(`policy: ${created.code}`);
const policy = created.policy;
const pins = {
  issuerRootPem: [ISSUER.publicPem],
  payeeRootPem: [],
  arbiterPem: [],
};

function hashText(label) {
  return createHash("sha256").update(label).digest("hex");
}
function flipLast(hex) {
  return hex.slice(0, -2) + (parseInt(hex.slice(-2), 16) ^ 1).toString(16).padStart(2, "0");
}
const RECEIPT = hashText("receipt-1");
const UNHELD = hashText("receipt-unheld");
const held = [RECEIPT];

function openingClaims(over = {}) {
  return {
    disputeId: DISPUTE_ID,
    receiptHashes: [RECEIPT],
    opener: issuerThumb,
    parties: [issuerThumb],
    claims: [{ receiptHash: RECEIPT, claims: ["amount"] }],
    checks: ["totals"],
    ...over,
  };
}
function disclosureClaims(opening, over = {}) {
  return {
    disputeId: opening.claims.disputeId,
    recipient: issuerThumb,
    receiptHashes: [...opening.claims.receiptHashes],
    claims: opening.claims.claims.map((row) => ({ receiptHash: row.receiptHash, claims: [...row.claims] })),
    createdMs: CREATED_MS,
    retentionUntilMs: UNTIL_MS,
    openingHash: disputeOpeningHash(opening),
    ...over,
  };
}
function retentionClaims(opening, disclosure, over = {}) {
  const names = [];
  for (const row of disclosure.receipt.claims.claims) names.push(...row.claims);
  names.sort();
  return {
    thumbprint: disclosure.receipt.claims.recipient,
    disputeId: disclosure.receipt.claims.disputeId,
    claims: names,
    retentionUntilMs: disclosure.receipt.claims.retentionUntilMs,
    checks: [...opening.claims.checks],
    disclosureHash: disclosureRecordHash(disclosure),
    ...over,
  };
}
// signDisputeOpeningUnchecked throws unknown-check for a check that is not in
// the control-field table. This case is signed with encodeCbor, cborMap and
// signCoseSign1 instead.
function sealOpeningRaw(claims, signer) {
  const payload = encodeCbor(cborMap([
    [OPENING.disputeId, claims.disputeId],
    [OPENING.receiptHashes, [...claims.receiptHashes]],
    [OPENING.opener, claims.opener],
    [OPENING.parties, [...claims.parties]],
    [OPENING.claims, claims.claims.map((row) => [row.receiptHash, [...row.claims]])],
    [OPENING.checks, [...claims.checks]],
  ]));
  const cose = signCoseSign1(payload, signer, CTY_DISPUTE_OPENING);
  const msg = decodeCoseSign1(cose);
  return {
    claims,
    coseHex: Buffer.from(cose).toString("hex"),
    publicKeyPem: signer.publicKeyPem,
    signature: Buffer.from(msg.signature).toString("base64"),
  };
}
function verdictExpected(result) {
  if (result.ok === true) return { ok: true };
  if (typeof result.code !== "string" || result.code === "") throw new Error("opening or disclosure result has no code");
  return { ok: false, code: result.code };
}
function reportExpected(report) {
  const expected = { ok: report.ok === true, guarantee: report.guarantee };
  if (Object.hasOwn(report, "refused")) expected.refused = report.refused;
  expected.findings = report.findings.map((item) => item.code);
  expected.warnings = report.warnings.map((item) => item.code);
  return expected;
}
function requireVerdict(id, result, code) {
  const expected = verdictExpected(result);
  if (expected.ok !== false || expected.code !== code) {
    throw new Error(`${id}: ${JSON.stringify(expected)}`);
  }
  return expected;
}
function requireReport(id, report, check) {
  const expected = reportExpected(report);
  if (!check(expected)) throw new Error(`${id}: ${JSON.stringify(expected)}`);
  return expected;
}

const goodOpening = signDisputeOpening(openingClaims(), issuerSigner);
const goodDisclosure = signDisclosureRecord(disclosureClaims(goodOpening), issuerSigner, pqSigner);
{
  let threw = false;
  try {
    signDisputeOpeningUnchecked(openingClaims({ checks: ["not-a-check"] }), issuerSigner);
  } catch (err) {
    threw = err instanceof Error && err.message === "unknown-check";
  }
  if (!threw) throw new Error("signDisputeOpeningUnchecked did not throw unknown-check");
}
{
  const removed = structuredClone(goodDisclosure);
  delete removed.pqCoseHex;
  requireVerdict(
    "pq member removed",
    verifyDisclosureRecord(removed, goodOpening, policy, pins, held),
    "dispute-shape",
  );
  const empty = structuredClone(goodDisclosure);
  empty.pqCoseHex = "";
  requireVerdict(
    "pq member empty",
    verifyDisclosureRecord(empty, goodOpening, policy, pins, held),
    "pq-signature-missing",
  );
}
{
  const stated = verifyDispute({
    opening: goodOpening,
    disclosure: goodDisclosure,
    retention: null,
    pins,
    heldReceiptHashes: held,
    policy,
  });
  requireReport("retention null", stated, (expected) => (
    expected.ok === false &&
    expected.guarantee === "conditional" &&
    expected.refused === "dispute-shape" &&
    expected.findings.length === 0 &&
    expected.warnings.length === 0
  ));
  const omitted = verifyDispute({
    opening: goodOpening,
    disclosure: goodDisclosure,
    pins,
    heldReceiptHashes: held,
    policy,
  });
  requireReport("retention omitted", omitted, (expected) => (
    expected.ok === true &&
    expected.guarantee === "conditional" &&
    !Object.hasOwn(expected, "refused") &&
    expected.findings.length === 0 &&
    expected.warnings.length === 1 &&
    expected.warnings[0] === "recipient-retention-unstated"
  ));
}

const cases = new Map();
function put(row) {
  if (cases.has(row.id)) throw new Error(`duplicate id ${row.id}`);
  cases.set(row.id, row);
}
function openingCase(id, note, opening, heldReceiptHashes = held) {
  const expected = requireVerdict(id, verifyDisputeOpening(opening, pins, heldReceiptHashes), id);
  const chainReport = verifyDispute({
    opening,
    disclosure: goodDisclosure,
    pins,
    heldReceiptHashes,
    policy,
  });
  const chain = {
    disclosure: goodDisclosure,
    policy: POLICY_CONFIG,
    report: requireReport(`${id} chain`, chainReport, (got) => got.refused === "opening-unverified"),
  };
  put({ id, kind: "opening", note, opening, pins, heldReceiptHashes, expected, chain });
}
function disclosureCase(id, note, disclosure, opening, code) {
  const result = verifyDisclosureRecord(disclosure, opening, policy, pins, held);
  const expected = code === null
    ? verdictExpected(result)
    : requireVerdict(id, result, code);
  if (code === null && expected.ok !== true) throw new Error(`${id}: ${JSON.stringify(expected)}`);
  put({
    id,
    kind: "disclosure",
    note,
    disclosure,
    opening,
    policy: POLICY_CONFIG,
    pins,
    heldReceiptHashes: held,
    expected,
  });
}
function disputeCase(id, note, opening, disclosure, retention, check) {
  const input = {
    opening,
    disclosure,
    pins,
    heldReceiptHashes: held,
    policy,
  };
  if (retention !== undefined) input.retention = retention;
  const expected = requireReport(id, verifyDispute(input), check);
  const row = {
    id,
    kind: "dispute",
    note,
    opening,
    disclosure,
    pins,
    heldReceiptHashes: held,
    policy: POLICY_CONFIG,
    expected,
  };
  if (retention !== undefined) row.retention = retention;
  put(row);
}
function openingDecoderCase(id, note, opening) {
  const result = verifyDisputeOpening(opening, pins, held);
  const expected = verdictExpected(result);
  if (expected.ok !== false || typeof expected.code !== "string" || expected.code === "") {
    throw new Error(`${id}: ${JSON.stringify(expected)}`);
  }
  const chainReport = verifyDispute({
    opening,
    disclosure: goodDisclosure,
    pins,
    heldReceiptHashes: held,
    policy,
  });
  const chain = {
    disclosure: goodDisclosure,
    policy: POLICY_CONFIG,
    report: requireReport(`${id} chain`, chainReport, (got) => got.refused === "opening-unverified"),
  };
  put({ id, kind: "opening", note, opening, pins, heldReceiptHashes: held, expected, chain });
}
function disclosureDecoderCase(id, note, disclosure) {
  const result = verifyDisclosureRecord(disclosure, goodOpening, policy, pins, held);
  const expected = verdictExpected(result);
  if (expected.ok !== false || typeof expected.code !== "string" || expected.code === "") {
    throw new Error(`${id}: ${JSON.stringify(expected)}`);
  }
  put({
    id,
    kind: "disclosure",
    note,
    disclosure,
    opening: goodOpening,
    policy: POLICY_CONFIG,
    pins,
    heldReceiptHashes: held,
    expected,
  });
}
function retentionDecoderCase(id, note, retention) {
  disputeCase(
    id,
    note,
    goodOpening,
    goodDisclosure,
    retention,
    (expected) => (
      expected.ok === false &&
      expected.guarantee === "conditional" &&
      typeof expected.refused === "string" &&
      expected.refused !== "" &&
      expected.findings.length === 0 &&
      expected.warnings.length === 0
    ),
  );
}

const shapeOpening = structuredClone(goodOpening);
shapeOpening.claims = { ...shapeOpening.claims, disputeId: "dispute-1-edited" };
openingCase("dispute-shape", "the presented dispute id differs from the signed opening", shapeOpening);

openingCase(
  "missing-dispute-id",
  "the signed opening has an empty dispute id",
  signDisputeOpeningUnchecked(openingClaims({ disputeId: "" }), issuerSigner),
);

openingCase(
  "unpinned-signer",
  "the opening is signed by a key the caller does not pin",
  signDisputeOpening(openingClaims({ opener: otherThumb, parties: [otherThumb] }), otherSigner),
);

openingCase(
  "receipt-unheld",
  "the opening names a receipt hash the caller does not hold, and that row has no claim names",
  signDisputeOpening(openingClaims({
    receiptHashes: [UNHELD],
    claims: [{ receiptHash: UNHELD, claims: [] }],
  }), issuerSigner),
);

{
  const oversized = structuredClone(goodOpening);
  const want = 2 * CBOR_MAX_BYTES + 1;
  if (oversized.coseHex.length >= want) throw new Error("opening coseHex is already past the byte cap");
  oversized.coseHex += "0".repeat(want - oversized.coseHex.length);
  openingCase("cbor-too-large", "the opening coseHex is longer than twice the CBOR byte cap", oversized);
}

openingCase(
  "opener-mismatch",
  "the signature verifies under a pin whose thumbprint is not opener",
  signDisputeOpeningUnchecked(openingClaims({ opener: otherThumb }), issuerSigner),
);

openingCase(
  "unknown-check",
  "the opening names a check that is not in the control-field table",
  sealOpeningRaw(openingClaims({ checks: ["not-a-check"] }), issuerSigner),
);

{
  const emptyPq = structuredClone(goodDisclosure);
  emptyPq.pqCoseHex = "";
  disclosureCase("pq-signature-missing", "pqCoseHex is an empty string", emptyPq, goodOpening, "pq-signature-missing");
}

disclosureCase(
  "opening-unverified",
  "openingHash is not the hash of the opening",
  signDisclosureRecord(disclosureClaims(goodOpening, { openingHash: hashText("other-opening") }), issuerSigner, pqSigner),
  goodOpening,
  "opening-unverified",
);

disclosureCase(
  "dispute-id-mismatch",
  "the disclosure dispute id is not the opening's",
  signDisclosureRecord(disclosureClaims(goodOpening, { disputeId: "dispute-2" }), issuerSigner, pqSigner),
  goodOpening,
  "dispute-id-mismatch",
);

disclosureCase(
  "recipient-not-party",
  "the recipient thumbprint is not a party, the opener, or an arbiter",
  signDisclosureRecord(disclosureClaims(goodOpening, { recipient: otherThumb }), issuerSigner, pqSigner),
  goodOpening,
  "recipient-not-party",
);

{
  const structuralOpening = signDisputeOpening(openingClaims({
    claims: [{ receiptHash: RECEIPT, claims: ["nonce"] }],
  }), issuerSigner);
  disclosureCase(
    "structural-claim",
    "the disclosure names the structural claim nonce",
    signDisclosureRecordUnchecked(disclosureClaims(structuralOpening), issuerSigner, pqSigner),
    structuralOpening,
    "structural-claim",
  );
}

disclosureCase(
  "claim-not-requested",
  "the disclosure names payer, which the opening did not request",
  signDisclosureRecord(disclosureClaims(goodOpening, {
    claims: [{ receiptHash: RECEIPT, claims: ["payer"] }],
  }), issuerSigner, pqSigner),
  goodOpening,
  "claim-not-requested",
);

{
  const outsideOpening = signDisputeOpening(openingClaims({
    claims: [{ receiptHash: RECEIPT, claims: ["payer"] }],
  }), issuerSigner);
  disclosureCase(
    "claim-outside-check",
    "the opening requests payer and its checks do not read payer",
    signDisclosureRecord(disclosureClaims(outsideOpening), issuerSigner, pqSigner),
    outsideOpening,
    "claim-outside-check",
  );
}

disclosureCase(
  "disclosure-accepted",
  "the disclosure matches its opening, the roots, and the held receipt hashes",
  goodDisclosure,
  goodOpening,
  null,
);

const refused = (code) => (expected) => (
  expected.ok === false &&
  expected.guarantee === "conditional" &&
  expected.refused === code &&
  expected.findings.length === 0 &&
  expected.warnings.length === 0
);

disputeCase(
  "retention-dispute-mismatch",
  "the statement's dispute id is not the disclosure's",
  goodOpening,
  goodDisclosure,
  signRecipientRetention(retentionClaims(goodOpening, goodDisclosure, { disputeId: "dispute-2" }), issuerSigner),
  refused("retention-dispute-mismatch"),
);

disputeCase(
  "retention-thumbprint-mismatch",
  "the statement thumbprint is not the disclosure recipient",
  goodOpening,
  goodDisclosure,
  signRecipientRetention(retentionClaims(goodOpening, goodDisclosure, { thumbprint: otherThumb }), otherSigner),
  refused("retention-thumbprint-mismatch"),
);

disputeCase(
  "retention-record-hash",
  "the statement's disclosure hash is not the disclosure record",
  goodOpening,
  goodDisclosure,
  signRecipientRetention(retentionClaims(goodOpening, goodDisclosure, {
    disclosureHash: hashText("other-disclosure"),
  }), issuerSigner),
  refused("retention-record-hash"),
);

{
  const broken = signRecipientRetention(retentionClaims(goodOpening, goodDisclosure), issuerSigner);
  broken.coseHex = flipLast(broken.coseHex);
  disputeCase(
    "retention-signature",
    "the last byte of the retention signature is flipped",
    goodOpening,
    goodDisclosure,
    broken,
    refused("retention-signature"),
  );
}

disputeCase(
  "retention-check-not-opened",
  "the statement names the check chain, which the opening does not",
  goodOpening,
  goodDisclosure,
  signRecipientRetention(retentionClaims(goodOpening, goodDisclosure, { checks: ["chain", "totals"] }), issuerSigner),
  refused("retention-check-not-opened"),
);

disputeCase(
  "retention-until-exceeded",
  "the statement keeps the disclosed claim past the disclosure's retention instant",
  goodOpening,
  goodDisclosure,
  signRecipientRetention(retentionClaims(goodOpening, goodDisclosure, { retentionUntilMs: UNTIL_MS + 1 }), issuerSigner),
  refused("retention-until-exceeded"),
);

{
  const payloadOpening = signDisputeOpening(openingClaims({ checks: ["receipt-payload"] }), issuerSigner);
  const payloadDisclosure = signDisclosureRecord(disclosureClaims(payloadOpening), issuerSigner, pqSigner);
  disputeCase(
    "retention-claim-undisclosed",
    "the statement names payer, which the checks read and the disclosure did not disclose",
    payloadOpening,
    payloadDisclosure,
    signRecipientRetention(retentionClaims(payloadOpening, payloadDisclosure, { claims: ["payer"] }), issuerSigner),
    refused("retention-claim-undisclosed"),
  );
}

disputeCase(
  "recipient-retention-unstated",
  "the dispute input has no retention member",
  goodOpening,
  goodDisclosure,
  undefined,
  (expected) => (
    expected.ok === true &&
    expected.guarantee === "conditional" &&
    !Object.hasOwn(expected, "refused") &&
    expected.findings.length === 0 &&
    expected.warnings.length === 1 &&
    expected.warnings[0] === "recipient-retention-unstated"
  ),
);

disputeCase(
  "recipient-claims-exceed-check",
  "the statement names payee and payer, which the opening's checks do not read, and its retention instant is later than the disclosure's",
  goodOpening,
  goodDisclosure,
  signRecipientRetention(retentionClaims(goodOpening, goodDisclosure, {
    claims: ["payee", "payer"],
    retentionUntilMs: UNTIL_MS + 1,
  }), issuerSigner),
  (expected) => (
    expected.ok === false &&
    expected.guarantee === "unconditional" &&
    !Object.hasOwn(expected, "refused") &&
    expected.warnings.length === 0 &&
    expected.findings.length === 2 &&
    expected.findings.every((code) => code === "recipient-claims-exceed-check")
  ),
);

disputeCase(
  "dispute-accepted",
  "the opening, the disclosure, and the retention statement agree",
  goodOpening,
  goodDisclosure,
  signRecipientRetention(retentionClaims(goodOpening, goodDisclosure), issuerSigner),
  (expected) => (
    expected.ok === true &&
    expected.guarantee === "unconditional" &&
    !Object.hasOwn(expected, "refused") &&
    expected.findings.length === 0 &&
    expected.warnings.length === 0
  ),
);

const HEX_CORRUPTIONS = [
  ["uppercase", "is uppercase", (hex) => hex.toUpperCase()],
  ["extra-digit", "has one extra hex digit", (hex) => `${hex}0`],
  ["last-byte-zz", "has zz as its last byte", (hex) => `${hex.slice(0, -2)}zz`],
  ["appended-00", "has 00 appended", (hex) => `${hex}00`],
  ["empty", "is an empty string", () => ""],
];
for (const [suffix, phrase, corrupt] of HEX_CORRUPTIONS) {
  const opening = structuredClone(goodOpening);
  opening.coseHex = corrupt(goodOpening.coseHex);
  openingDecoderCase(`opening-${suffix}`, `the opening coseHex ${phrase}`, opening);
}
for (const [suffix, phrase, corrupt] of HEX_CORRUPTIONS) {
  const disclosure = structuredClone(goodDisclosure);
  disclosure.receipt.coseHex = corrupt(goodDisclosure.receipt.coseHex);
  disclosureDecoderCase(`disclosure-cose-${suffix}`, `the disclosure coseHex ${phrase}`, disclosure);
}
for (const [suffix, phrase, corrupt] of HEX_CORRUPTIONS) {
  const disclosure = structuredClone(goodDisclosure);
  disclosure.pqCoseHex = corrupt(goodDisclosure.pqCoseHex);
  disclosureDecoderCase(`disclosure-pq-${suffix}`, `the disclosure pqCoseHex ${phrase}`, disclosure);
}
const goodRetention = signRecipientRetention(retentionClaims(goodOpening, goodDisclosure), issuerSigner);
for (const [suffix, phrase, corrupt] of HEX_CORRUPTIONS) {
  const retention = structuredClone(goodRetention);
  retention.coseHex = corrupt(goodRetention.coseHex);
  retentionDecoderCase(`retention-${suffix}`, `the retention coseHex ${phrase}`, retention);
}

const ORDER = [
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
if (cases.size !== ORDER.length) throw new Error(`case count ${cases.size}`);
const ordered = ORDER.map(([id, kind]) => {
  const row = cases.get(id);
  if (!row || row.kind !== kind) throw new Error(`missing ${kind} case ${id}`);
  return row;
});

const file = {
  format: "cedulon-verifier-vectors/dispute/1",
  reference: {
    packages: published,
    signatures: "ML-DSA-87 signing is hedged, so regenerating changes signature bytes and not the verdicts",
  },
  policy: POLICY_CONFIG,
  keys: {
    issuer: ISSUER.publicPem,
    other: OTHER.publicPem,
    mlDsa87: PQ.publicPem,
    seeds: "Ed25519 RFC 8032 section 7.1 test 1 (issuer) and test 2 (other); ML-DSA-87 seed 0x01 repeated",
  },
  cases: ordered,
};
writeFileSync(new URL("./dispute-v1.json", import.meta.url), JSON.stringify(file, null, 2) + "\n");
for (const row of ordered) {
  console.log(`${row.kind} ${row.id} ${JSON.stringify(row.expected)}`);
}
console.log(`${ordered.length} cases`);
