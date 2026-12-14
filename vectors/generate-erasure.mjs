// Generates erasure-v1.json from the published @cedulon/cose, @cedulon/core
// and @cedulon/receipts 0.23.0. Those packages are installed under
// vectors/erasure-0230 and are never resolved from vectors/package.json.
// ML-DSA-87 signing is hedged, so regenerating changes the PQ signature bytes
// but not the case ids or the verdicts.
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadVerdicts, verdictDiffs } from "./erasure-verdicts.mjs";

const CTY = "application/cedulon-erasure-record";
const ERASURE = {
  receiptHashes: -70901,
  claims: -70902,
  erasedAtMs: -70903,
  basis: -70904,
  signer: -70905,
};
const NAMES = ["amount", "currency", "payee", "payer", "x402PaymentRef"];
const ED_PKCS8 = "302e020100300506032b657004220420";
const MLDSA87_SEED_PKCS8 = "3034020100300b060960864801650304031304228020";
const HEX_MAX = 131072;
const HERE = path.dirname(fileURLToPath(import.meta.url));
const INSTALL = path.join(HERE, "erasure-0230");
const PUBLISHED = ["@cedulon/cose", "@cedulon/core", "@cedulon/receipts"];

if (process.argv.length > 2) {
  console.error("usage: node generate-erasure.mjs");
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
    throw new Error("vectors/erasure-0230 is not installed; run npm ci in that directory");
  }
  const lock = JSON.parse(readFileSync(lockPath, "utf8"));
  const packages = {};
  for (const name of PUBLISHED) {
    const entry = lock.packages?.[`node_modules/${name}`];
    if (!entry || entry.version !== "0.23.0") {
      throw new Error(`${name} is not pinned to 0.23.0 in vectors/erasure-0230/package-lock.json`);
    }
    if (typeof entry.integrity !== "string" || !entry.integrity.startsWith("sha512-")) {
      throw new Error(`${name} has no registry integrity`);
    }
    if (typeof entry.resolved !== "string" || !entry.resolved.startsWith("https://registry.npmjs.org/@cedulon/")) {
      throw new Error(`${name} is not resolved from the npm registry`);
    }
    const manifestPath = path.join(INSTALL, "node_modules", ...name.split("/"), "package.json");
    if (!existsSync(manifestPath)) {
      throw new Error(`${name} is not installed under vectors/erasure-0230; run npm ci there`);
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
const coseEntry = resolveBare(path.join(INSTALL, "node_modules", "@cedulon", "receipts", "dist", "index.js"), "@cedulon/cose");
const coseFromCore = resolveBare(path.join(INSTALL, "node_modules", "@cedulon", "core", "dist", "index.js"), "@cedulon/cose");
const installedCose = insideInstall(path.join(INSTALL, "node_modules", "@cedulon", "cose", "dist", "index.js"));
if (coseEntry !== installedCose || coseFromCore !== installedCose) {
  throw new Error("createHybridPolicy is not the @cedulon/cose copy @cedulon/receipts resolves");
}
// receipts and core resolve the one installed @cedulon/cose (checked above),
// so createHybridPolicy below is the copy their verifiers check against.
const cose = await import(pathToFileURL(coseEntry).href);
const receipts = await import(pathToFileURL(insideInstall(path.join(INSTALL, "node_modules", "@cedulon", "receipts", "dist", "index.js"))).href);
const core = await import(pathToFileURL(insideInstall(path.join(INSTALL, "node_modules", "@cedulon", "core", "dist", "index.js"))).href);
if (cose.CTY_ERASURE_RECORD !== CTY) {
  throw new Error("the isolated @cedulon/cose does not name the erasure content type");
}
if (typeof core.isUintClaim !== "function" || typeof core.isValidHashText !== "function") {
  throw new Error("the isolated @cedulon/core does not export the claim predicates");
}
const {
  cborMap,
  encodeCbor,
  signCoseSign1,
  signPqCoseSign1,
  decodeCoseSign1,
  createHybridPolicy,
  pemSigner,
  pemPqSigner,
} = cose;
const { keyThumbprint, signErasureRecord, signErasureRecordUnchecked, verifyErasureRecord } = receipts;

function edFromSeed(seedHex) {
  const privateKey = createPrivateKey({ key: Buffer.from(ED_PKCS8 + seedHex, "hex"), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ type: "spki", format: "der" });
  return {
    privateKey,
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    kid: createHash("sha256").update(spki).digest().subarray(0, 8),
  };
}
function mldsaFromSeed(seedHex) {
  const privateKey = createPrivateKey({
    key: Buffer.from(MLDSA87_SEED_PKCS8 + seedHex, "hex"),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ type: "spki", format: "der" });
  return {
    privateKey,
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    kid: createHash("sha256").update(spki).digest().subarray(0, 8),
  };
}

const ISSUER = edFromSeed("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
const OTHER = edFromSeed("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
const PQ = mldsaFromSeed("01".repeat(32));
const PQ_OTHER = mldsaFromSeed("02".repeat(32));
const issuerThumb = keyThumbprint(ISSUER.publicPem);
const otherThumb = keyThumbprint(OTHER.publicPem);
const issuerSigner = pemSigner(ISSUER.privatePem, ISSUER.publicPem);
const otherSigner = pemSigner(OTHER.privatePem, OTHER.publicPem);
const pqSigner = pemPqSigner(PQ.privatePem, PQ.publicPem);
const pqOtherSigner = pemPqSigner(PQ_OTHER.privatePem, PQ_OTHER.publicPem);

const POLICY_CONFIG = {
  mode: "hybrid",
  issuerId: "vectors",
  receiptPairs: [{ ed25519Spki: ISSUER.publicPem, mlDsa87Spki: PQ.publicPem }],
  checkpointPairs: [{ ed25519Spki: ISSUER.publicPem, mlDsa87Spki: PQ.publicPem }],
};
const created = createHybridPolicy(POLICY_CONFIG);
if (!created.ok) throw new Error(`policy: ${created.code}`);
const policy = created.policy;
const pins = [ISSUER.publicPem];

function compareText(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}
function hashText(label) {
  return createHash("sha256").update(label).digest("hex");
}
function hashes(n, prefix) {
  return Array.from({ length: n }, (_, i) => hashText(`${prefix}-${i}`)).sort(compareText);
}
function rowsFor(list, names) {
  return list.map((receiptHash) => ({ receiptHash, claims: [...names] }));
}
function body({ list, names = ["amount"], erasedAtMs = 1700000000000, basis = "retention-ended", signer = issuerThumb }) {
  return {
    receiptHashes: [...list],
    claims: rowsFor(list, names),
    erasedAtMs,
    basis,
    signer,
  };
}
function encodeBody(claims, entries) {
  const pairs = entries ?? [
    [ERASURE.receiptHashes, [...claims.receiptHashes]],
    [ERASURE.claims, claims.claims.map((row) => [row.receiptHash, [...row.claims]])],
    [ERASURE.erasedAtMs, claims.erasedAtMs],
    [ERASURE.basis, claims.basis],
    [ERASURE.signer, claims.signer],
  ];
  return encodeCbor(cborMap(pairs));
}
function pqHalf({ key = PQ, alg = -50, classic, payload, digest = null }) {
  const pairDigest = digest ?? createHash("sha384").update(classic).digest();
  const protectedBytes = encodeCbor(cborMap([
    [1, alg],
    [3, CTY],
    [4, new Uint8Array(key.kid)],
    ["cedulon-pair", [1, [-19, -50], new Uint8Array(pairDigest)]],
  ]));
  const toBeSigned = encodeCbor(["Signature1", new Uint8Array(protectedBytes), new Uint8Array(0), new Uint8Array(payload)]);
  const signature = sign(null, toBeSigned, key.privateKey);
  return encodeCbor([new Uint8Array(protectedBytes), cborMap([]), new Uint8Array(payload), new Uint8Array(signature)]);
}
function assemble(claims, cose, pq, publicPem = ISSUER.publicPem) {
  // An oversized payload cannot be decoded back; the outer signature text is not the trust decision.
  let signature = "YQ==";
  try {
    signature = Buffer.from(decodeCoseSign1(cose).signature).toString("base64");
  } catch (err) {
    if (!(err instanceof Error) || err.message !== "cbor-too-large") throw err;
  }
  return {
    hybrid: 1,
    receipt: {
      claims,
      coseHex: Buffer.from(cose).toString("hex"),
      publicKeyPem: publicPem,
      encoding: "cose",
      signature,
    },
    pqCoseHex: Buffer.from(pq).toString("hex"),
  };
}
function signed(claims, classic = issuerSigner, pq = pqSigner, publicPem = ISSUER.publicPem) {
  return signErasureRecord(claims, classic, pq);
}
function manual(claims, { payload = encodeBody(claims), classicKey = ISSUER, pqKey = PQ, alg = -50, digest } = {}) {
  const cose = signCoseSign1(payload, pemSigner(classicKey.privatePem, classicKey.publicPem), CTY);
  const pq = pqHalf({ key: pqKey, alg, classic: cose, payload, digest });
  return assemble(claims, cose, pq, classicKey.publicPem);
}

const one = hashes(1, "one");
const three = hashes(3, "three");
const baseClaims = body({ list: one });
const subjectClaims = body({ list: one, basis: "subject-request" });
const severalClaims = body({ list: three });
const manyNames = body({ list: one, names: NAMES });
const base = signed(baseClaims);
const subject = signed(subjectClaims);
const several = signed(severalClaims);
const named = signed(manyNames);

const cases = [];
function add(id, note, evidence, extra = {}) {
  if (cases.some((c) => c.id === id)) throw new Error(`duplicate id ${id}`);
  const pinArg = Object.hasOwn(extra, "pins") ? extra.pins : pins;
  const policyArg = Object.hasOwn(extra, "policy") ? extra.policy : policy;
  let reference;
  try {
    const result = verifyErasureRecord(evidence, pinArg, policyArg);
    reference = result.ok === true ? { ok: true } : { ok: false, code: result.code };
  } catch (err) {
    throw new Error(`${id} threw ${err instanceof Error ? err.message : err}`);
  }
  const row = { id, note, evidence, reference };
  if (Object.hasOwn(extra, "pins")) row.pins = extra.pins;
  if (Object.hasOwn(extra, "policy")) row.policy = extra.policy;
  cases.push(row);
}
// createHybridPolicy refuses a bad issuerId as hybrid-policy-invalid (detail issuer-id).
// The verifiers return hybrid-policy-invalid for a policy they reject, so that code is
// recorded as itself. verifyErasureRecord is not called with the raw config: add() does
// that, and a config createHybridPolicy accepts is refused on that path.
function addIssuer(id, note, issuerId) {
  if (cases.some((c) => c.id === id)) throw new Error(`duplicate id ${id}`);
  const config = { ...structuredClone(POLICY_CONFIG), issuerId };
  const created = createHybridPolicy(config);
  let reference;
  if (!created.ok) {
    if (created.code !== "hybrid-policy-invalid") {
      throw new Error(`${id}: unmapped policy refusal ${created.code}`);
    }
    reference = { ok: false, code: "hybrid-policy-invalid" };
  } else {
    let result;
    try {
      result = verifyErasureRecord(base, pins, created.policy);
    } catch (err) {
      throw new Error(`${id} threw ${err instanceof Error ? err.message : err}`);
    }
    reference = result.ok === true ? { ok: true } : { ok: false, code: result.code };
  }
  cases.push({ id, note, evidence: base, policy: config, reference });
}
function vary(record, edit) {
  const copy = structuredClone(record);
  edit(copy);
  return copy;
}
function flipLast(hex) {
  return hex.slice(0, -2) + (parseInt(hex.slice(-2), 16) ^ 1).toString(16).padStart(2, "0");
}

add("basis-retention-ended", "one receipt, the claim amount, basis retention-ended", base);
add("encoding-json", "the receipt encoding is json", vary(base, (r) => { r.receipt.encoding = "json"; }));
add("encoding-missing", "the receipt has no encoding", vary(base, (r) => { delete r.receipt.encoding; }));
add("claims-differ", "the presented claim name differs from the signed one", vary(base, (r) => { r.receipt.claims.claims[0].claims = ["payer"]; }));
add("empty-receipt-hashes", "receiptHashes is empty", vary(base, (r) => { r.receipt.claims.receiptHashes = []; r.receipt.claims.claims = []; }));
add("empty-claim-names", "a row's claim list is empty", vary(base, (r) => { r.receipt.claims.claims[0].claims = []; }));
add("erased-at-negative", "erasedAtMs is -1", vary(base, (r) => { r.receipt.claims.erasedAtMs = -1; }));
add("erased-at-fraction", "erasedAtMs is 1.5", vary(base, (r) => { r.receipt.claims.erasedAtMs = 1.5; }));
add("erased-at-unsafe", "erasedAtMs is 2^53, which is not a safe integer", vary(base, (r) => { r.receipt.claims.erasedAtMs = 9007199254740992; }));
add("erased-at-string", "erasedAtMs is text", vary(base, (r) => { r.receipt.claims.erasedAtMs = "1700000000000"; }));
add("erased-at-bool", "erasedAtMs is true", vary(base, (r) => { r.receipt.claims.erasedAtMs = true; }));
add("basis-unknown", "basis is not one of the two names", vary(base, (r) => { r.receipt.claims.basis = "court-order"; }));
add("signer-hash-malformed", "signer is not 64 lowercase hex characters", vary(base, (r) => { r.receipt.claims.signer = "ab"; }));
add("claims-missing-field", "the claims object has no basis", vary(base, (r) => { delete r.receipt.claims.basis; }));
add("claims-extra-field", "the claims object has a member that is not a claim", vary(base, (r) => { r.receipt.claims.note = "x"; }));
add("type-hashes-string", "receiptHashes is a string", vary(base, (r) => { r.receipt.claims.receiptHashes = one[0]; }));
add("type-hash-number", "a receipt hash is a number", vary(base, (r) => { r.receipt.claims.receiptHashes = [1]; r.receipt.claims.claims = [{ receiptHash: 1, claims: ["amount"] }]; }));
add("type-rows-string", "claims is a string", vary(base, (r) => { r.receipt.claims.claims = "amount"; }));
add("type-row-string", "a row is a string", vary(base, (r) => { r.receipt.claims.claims = ["amount"]; }));
add("type-name-number", "a claim name is a number", vary(base, (r) => { r.receipt.claims.claims[0].claims = [1]; }));
add("type-basis-number", "basis is a number", vary(base, (r) => { r.receipt.claims.basis = 1; }));
add("type-signer-number", "signer is a number", vary(base, (r) => { r.receipt.claims.signer = 1; }));
add("wrapper-version-text", "hybrid is the string 1", vary(base, (r) => { r.hybrid = "1"; }));
add("wrapper-extra-key", "the record has a fourth member", vary(base, (r) => { r.note = "x"; }));
add("receipt-extra-key", "the receipt has a member that is not in the envelope", vary(base, (r) => { r.receipt.note = "x"; }));
add("receipt-null", "receipt is null", vary(base, (r) => { r.receipt = null; }));
add("outer-fake-key", "a different publicKeyPem and signature around the signed bytes", vary(base, (r) => { r.receipt.publicKeyPem = OTHER.publicPem; r.receipt.signature = "bm90LXRoZS1zaWduYXR1cmU"; }));
add("signer-mismatch", "the classic signature verifies, and signer is another key's thumbprint", signErasureRecordUnchecked({ ...baseClaims, signer: otherThumb }, issuerSigner, pqSigner));
add("unpinned-signer", "signed by a key the caller does not pin", signed(body({ list: one, signer: otherThumb }), otherSigner, pqOtherSigner));
add("classic-broken-pq-missing", "a broken classic signature and no PQ half", vary(base, (r) => { r.receipt.coseHex = flipLast(r.receipt.coseHex); delete r.pqCoseHex; }));
add("pq-missing", "no pqCoseHex", vary(base, (r) => { delete r.pqCoseHex; }));
add("pq-empty", "pqCoseHex is empty", vary(base, (r) => { r.pqCoseHex = ""; }));
add("pq-broken", "the last PQ signature bit is flipped", vary(base, (r) => { r.pqCoseHex = flipLast(r.pqCoseHex); }));
add("pq-other-record", "the PQ half of another valid record", vary(base, (r) => { r.pqCoseHex = subject.pqCoseHex; }));
{
  const payload = encodeBody(baseClaims);
  const cose = signCoseSign1(payload, issuerSigner, CTY);
  add("pq-payload-mismatch", "the PQ payload is not the classic payload", assemble(baseClaims, cose, pqHalf({ classic: cose, payload: encodeCbor("other") })));
  add("pq-pair-digest-mismatch", "the cedulon-pair digest is over other bytes", assemble(baseClaims, cose, pqHalf({ classic: cose, payload, digest: createHash("sha384").update("other").digest() })));
  add("pq-alg-mismatch", "the PQ algorithm is -49", assemble(baseClaims, cose, pqHalf({ classic: cose, payload, alg: -49 })));
  add("pair-outside-policy", "the ML-DSA key is not in a configured pair", assemble(baseClaims, cose, pqHalf({ key: PQ_OTHER, classic: cose, payload })));
}
add("policy-invalid", "the policy is not a hybrid policy", base, { policy: { mode: "audit" } });
// A lone surrogate issuerId ("\ud800") is not a shared case. Node JSON.parse keeps
// U+D800 (one UTF-16 code unit, charCodeAt 0xD800, and the reference issuer check
// accepts it). Python json.loads keeps U+D800. Jackson, as Verifier.jsonMapper is
// built, keeps U+D800 (String.length 1). Go's encoding/json replaces the unit with
// U+FFFD, so the verifier never sees U+D800. serde_json refuses the text with
// "unexpected end of hex escape"; that is a JSON reader error, not a verifier
// refusal code, and the Rust test would fail to parse this file. The case cannot
// pass in every language.
{
  const surrogate = JSON.parse('"\\ud800"');
  const created = createHybridPolicy({ ...POLICY_CONFIG, issuerId: surrogate });
  let verdict;
  if (!created.ok) verdict = `${created.code}${created.detail ? " " + created.detail : ""}`;
  else {
    const result = verifyErasureRecord(base, pins, created.policy);
    verdict = result.ok ? "ok" : result.code;
  }
  console.log(`lone surrogate: reader U+${surrogate.charCodeAt(0).toString(16)} length ${surrogate.length}; reference ${verdict}`);
}
{
  const grinning = "\u{1F600}";
  const ascii = (n) => "a".repeat(n);
  if (grinning.length !== 2) throw new Error("U+1F600 is not two UTF-16 code units");
  addIssuer("issuer-id-128-u1f600", "issuerId is 128 copies of U+1F600, 256 UTF-16 code units", grinning.repeat(128));
  addIssuer("issuer-id-129-u1f600", "issuerId is 129 copies of U+1F600, 258 UTF-16 code units", grinning.repeat(129));
  addIssuer("issuer-id-254-ascii-u1f600", "issuerId is 254 ASCII characters and one U+1F600, 256 UTF-16 code units", ascii(254) + grinning);
  addIssuer("issuer-id-255-ascii-u1f600", "issuerId is 255 ASCII characters and one U+1F600, 257 UTF-16 code units", ascii(255) + grinning);
  addIssuer("issuer-id-256-ascii", "issuerId is 256 ASCII characters", ascii(256));
  addIssuer("issuer-id-257-ascii", "issuerId is 257 ASCII characters", ascii(257));
  addIssuer("issuer-id-empty", "issuerId is the empty string", "");
  addIssuer("issuer-id-0x1f", "issuerId is one U+001F", "\u001F");
  addIssuer("issuer-id-0x20", "issuerId is one U+0020", "\u0020");
  addIssuer("issuer-id-0x7f", "issuerId is one U+007F", "\u007F");
  addIssuer("issuer-id-0x80", "issuerId is one U+0080", "\u0080");
}
add("pins-malformed", "the pin list is null", base, { pins: null });
add("classic-hex-upper", "classic coseHex is uppercase", vary(base, (r) => { r.receipt.coseHex = r.receipt.coseHex.toUpperCase(); }));
add("classic-hex-too-long", "classic coseHex is longer than 131072 characters", vary(base, (r) => { r.receipt.coseHex = r.receipt.coseHex + "0".repeat(HEX_MAX + 1 - r.receipt.coseHex.length); }));
add("payload-too-long", "the classic payload byte string is 16385 octets", manual(baseClaims, { payload: new Uint8Array(16385) }));
add("pq-hex-too-long", "pqCoseHex is longer than 131072 characters", vary(base, (r) => { r.pqCoseHex = r.pqCoseHex + "0".repeat(HEX_MAX + 1 - r.pqCoseHex.length); }));
add("payload-label-missing", "the signed map has no basis label", manual(baseClaims, { payload: encodeBody(baseClaims, [[ERASURE.receiptHashes, [...one]], [ERASURE.claims, [[one[0], ["amount"]]]], [ERASURE.erasedAtMs, 1700000000000], [ERASURE.signer, issuerThumb]]) }));
add("payload-label-extra", "the signed map has a sixth label", manual(baseClaims, { payload: encodeBody(baseClaims, [[ERASURE.receiptHashes, [...one]], [ERASURE.claims, [[one[0], ["amount"]]]], [ERASURE.erasedAtMs, 1700000000000], [ERASURE.basis, "retention-ended"], [ERASURE.signer, issuerThumb], [-70906, 0]]) }));
{
  const at23 = body({ list: one, erasedAtMs: 23 });
  const encoded = Buffer.from(encodeBody(at23));
  const marker = Buffer.from("3a000114f617", "hex");
  const at = encoded.indexOf(marker);
  if (at < 0 || encoded.indexOf(marker, at + 1) >= 0) throw new Error("erasedAtMs 23 encoding was not unique");
  const widened = Buffer.concat([encoded.subarray(0, at + marker.length - 1), Buffer.from("1817", "hex"), encoded.subarray(at + marker.length)]);
  add("payload-nondeterministic", "the same payload with erasedAtMs 23 written in two bytes", manual(at23, { payload: new Uint8Array(widened) }));
}

add("basis-subject-request", "one receipt, the claim amount, basis subject-request", subject);
add("receipts-several", "three receipts, one claim each", several);
add("unsorted-rows", "the rows are not in hash order", vary(several, (r) => { const rows = r.receipt.claims.claims; [rows[0], rows[1]] = [rows[1], rows[0]]; }));
add("repeated-row", "two rows name one receipt hash", vary(several, (r) => { r.receipt.claims.claims[1].receiptHash = r.receipt.claims.claims[0].receiptHash; }));
add("receipt-hashes-unsorted", "receiptHashes is not in hash order", vary(several, (r) => { const hashes = r.receipt.claims.receiptHashes; [hashes[0], hashes[1]] = [hashes[1], hashes[0]]; }));
add("receipt-hashes-repeated", "receiptHashes repeats an entry", vary(several, (r) => { r.receipt.claims.receiptHashes[1] = r.receipt.claims.receiptHashes[0]; }));
add("hash-invalid", "a receipt hash is not lowercase hex", vary(several, (r) => { const bad = "zz".repeat(32); r.receipt.claims.receiptHashes[0] = bad; r.receipt.claims.claims[0].receiptHash = bad; }));
{
  const list256 = hashes(256, "bound");
  const list257 = hashes(257, "over");
  add("rows-256", "256 presented rows, which the count allows and the signed payload does not hold", vary(several, (r) => { r.receipt.claims = body({ list: list256 }); }));
  add("rows-257", "257 presented rows", vary(several, (r) => { r.receipt.claims = body({ list: list257 }); }));
}

add("claims-several", "one receipt and every erasable claim name", named);
add("unsorted-names", "the claim names are not in order", vary(named, (r) => { r.receipt.claims.claims[0].claims = [...NAMES].reverse(); }));
add("repeated-name", "the claim name amount is repeated", vary(named, (r) => { r.receipt.claims.claims[0].claims = ["amount", "amount"]; }));
add("claim-name-unknown", "a claim name is not erasable", vary(named, (r) => { r.receipt.claims.claims[0].claims = ["memo"]; }));
add("names-32", "32 claim names, the length bound, here thirty-two copies of amount", vary(named, (r) => { r.receipt.claims.claims[0].claims = Array.from({ length: 32 }, () => "amount"); }));
add("names-33", "33 claim names", vary(named, (r) => { r.receipt.claims.claims[0].claims = Array.from({ length: 33 }, () => "amount"); }));
add("row-missing-field", "a row has no claims", vary(named, (r) => { delete r.receipt.claims.claims[0].claims; }));
add("row-extra-field", "a row has a third member", vary(named, (r) => { r.receipt.claims.claims[0].note = "x"; }));

function must(label, evidence, pinArg, policyArg, code, calls) {
  const result = verifyErasureRecord(evidence, pinArg, policyArg);
  const got = result.ok ? "ok" : result.code;
  if (got !== code) throw new Error(`self-check ${label}: ${got}, expected ${code}`);
  if (calls && calls() !== 0) throw new Error(`self-check ${label}: a getter was called`);
}
{
  let calls = 0;
  const record = structuredClone(base);
  Object.defineProperty(record, "hybrid", { get() { calls += 1; return 1; }, enumerable: true });
  must("getter-hybrid", record, pins, policy, "erasure-shape", () => calls);
  calls = 0;
  const claims = structuredClone(base.receipt.claims);
  Object.defineProperty(claims, "basis", { get() { calls += 1; return "retention-ended"; }, enumerable: true });
  must("getter-basis", vary(base, (r) => { r.receipt.claims = claims; }), pins, policy, "erasure-shape", () => calls);
  calls = 0;
  const listed = [one[0]];
  Object.defineProperty(listed, "0", { get() { calls += 1; return one[0]; }, enumerable: true });
  const viaGetter = structuredClone(base.receipt.claims);
  viaGetter.receiptHashes = listed;
  must("getter-index", vary(base, (r) => { r.receipt.claims = viaGetter; }), pins, policy, "erasure-shape", () => calls);
  const hidden = structuredClone(base.receipt.claims);
  Object.defineProperty(hidden, "hidden", { value: 1, enumerable: false });
  must("non-enumerable", vary(base, (r) => { r.receipt.claims = hidden; }), pins, policy, "erasure-shape");
  const oddArray = [one[0]];
  Object.setPrototypeOf(oddArray, Object.create(Array.prototype));
  must("array-prototype", vary(base, (r) => { r.receipt.claims = { ...structuredClone(base.receipt.claims), receiptHashes: oddArray }; }), pins, policy, "erasure-shape");
  const inheritedOnly = Object.create({ basis: "retention-ended" });
  for (const key of ["receiptHashes", "claims", "erasedAtMs", "signer"]) inheritedOnly[key] = structuredClone(base.receipt.claims)[key];
  must("inherited-required", vary(base, (r) => { r.receipt.claims = inheritedOnly; }), pins, policy, "erasure-shape");
  const inheritedExtra = Object.assign(Object.create({ extra: "x" }), structuredClone(base.receipt.claims));
  const extra = verifyErasureRecord(vary(base, (r) => { r.receipt.claims = inheritedExtra; }), pins, policy);
  console.log(`self-check inherited-extra: ${extra.ok ? "ok" : extra.code}`);
  calls = 0;
  const pinList = [ISSUER.publicPem];
  Object.defineProperty(pinList, "0", { get() { calls += 1; return ISSUER.publicPem; }, enumerable: true });
  must("getter-pin", base, pinList, policy, "erasure-shape", () => calls);
}

const file = {
  format: "cedulon-verifier-vectors/erasure/1",
  reference: {
    packages: published,
    signatures: "ML-DSA-87 signing is hedged, so regenerating changes signature bytes and not the verdicts",
  },
  policy: POLICY_CONFIG,
  keys: {
    issuer: ISSUER.publicPem,
    other: OTHER.publicPem,
    mlDsa87: PQ.publicPem,
    mlDsa87Other: PQ_OTHER.publicPem,
    issuerPins: pins,
    seeds: "Ed25519 RFC 8032 section 7.1 test 1 (issuer) and test 2 (other); ML-DSA-87 seeds 0x01 repeated (pair) and 0x02 repeated (other)",
  },
  cases,
};
const diffs = verdictDiffs(loadVerdicts(HERE), cases);
if (diffs.length > 0) {
  for (const line of diffs) console.error(line);
  throw new Error("erasure id, verdict or code differs from erasure-verdicts.json");
}
writeFileSync(new URL("./erasure-v1.json", import.meta.url), JSON.stringify(file, null, 2) + "\n");
const counts = {};
for (const c of cases) {
  const name = c.reference.ok ? "ok" : c.reference.code;
  counts[name] = (counts[name] ?? 0) + 1;
}
console.log(`${cases.length} cases`);
console.log(Object.entries(counts).map(([k, n]) => `${k} ${n}`).join(", "));
