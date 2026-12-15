// Generates sealed-v1.json from the published Cedulon 0.23.0 packages: eight
// sealed disclosure cases that @cedulon/disclosure-hpke opens or refuses, and
// a copy of the draft-ietf-hpke-pq-05 Appendix A.6 known-answer test.
// The packages are installed under vectors/sealed-0230 and are never resolved
// from vectors/package.json. HPKE encapsulation, the SD-CWT salts, the key
// binding token's cti and ML-DSA-87 signing are randomized, so regenerating
// changes those bytes; the case ids, verdicts, refusal codes, opened claims,
// plaintext lengths and the A.6 copy stay the same.
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const INSTALL = path.join(HERE, "sealed-0230");
const DIRECT = ["@cedulon/cose", "@cedulon/disclosure-hpke", "@cedulon/receipts"];
// Every package the lockfile holds, at the version it must hold.
const LOCKED = {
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
const A6_FILE = "hpke-pq-05-a6.txt";
const A6_SHA256 = "9928cb17d3c96551633c41cd4e2ada709bbe1b4ce1d420eec1b1a4eafecd6f10";
const ED_PKCS8 = "302e020100300506032b657004220420";
const MLDSA87_SEED_PKCS8 = "3034020100300b060960864801650304031304228020";
const DISPUTE_ID = "dispute-sealed-1";
const CREATED_MS = 1700000000000;
const NOW_MS = 1700000060000;
const NOT_AFTER_MS = 1700003600000;
const UNTIL_MS = 1700086400000;
const RECIPIENT_SEED_LABEL = "cedulon-verifiers sealed-v1 recipient MLKEM1024-P384";
const HDR_ALG = 1;
const HDR_KID = 4;
const HDR_EK = -4;
const HDR_KEM_STATEMENT_HASH = -71001;
const HDR_RECEIPT_HASH = -71002;
const ALG_A256GCM = 3;
const CLAIM_KEYS = { payer: -70001, payee: -70002, amount: -70003, currency: -70004, x402PaymentRef: -70008 };
const HIDEABLE = ["payer", "payee", "amount", "currency", "x402PaymentRef"];

if (process.argv.length > 2) {
  console.error("usage: node generate-sealed.mjs");
  process.exit(1);
}

function insideInstall(file) {
  const rel = path.relative(path.join(INSTALL, "node_modules"), path.resolve(file));
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`${file} resolved outside the isolated install`);
  }
  return path.resolve(file);
}

function sortedNames(names) {
  return [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function readPublished() {
  const lockPath = path.join(INSTALL, "package-lock.json");
  if (!existsSync(lockPath)) {
    throw new Error("vectors/sealed-0230 is not installed; run npm ci in that directory");
  }
  const lock = JSON.parse(readFileSync(lockPath, "utf8"));
  const root = lock.packages?.[""]?.dependencies ?? {};
  const rootNames = sortedNames(Object.keys(root));
  if (rootNames.join(",") !== DIRECT.join(",") || DIRECT.some((name) => root[name] !== "0.23.0")) {
    throw new Error("vectors/sealed-0230 does not depend on exactly @cedulon/cose, @cedulon/disclosure-hpke and @cedulon/receipts 0.23.0");
  }
  const lockedNames = sortedNames(
    Object.keys(lock.packages ?? {})
      .filter((key) => key !== "")
      .map((key) => {
        if (!key.startsWith("node_modules/") || key.slice("node_modules/".length).includes("node_modules/")) {
          throw new Error(`vectors/sealed-0230 locks a nested package ${key}`);
        }
        return key.slice("node_modules/".length);
      }),
  );
  const wantNames = sortedNames(Object.keys(LOCKED));
  if (lockedNames.join(",") !== wantNames.join(",")) {
    throw new Error(`vectors/sealed-0230 locks ${lockedNames.join(", ") || "no packages"}`);
  }
  const packages = {};
  for (const name of wantNames) {
    const entry = lock.packages[`node_modules/${name}`];
    if (entry.version !== LOCKED[name]) {
      throw new Error(`${name} is not pinned to ${LOCKED[name]} in vectors/sealed-0230/package-lock.json`);
    }
    if (typeof entry.integrity !== "string" || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(entry.integrity)) {
      throw new Error(`${name} has no sha512 registry integrity`);
    }
    if (typeof entry.resolved !== "string" || !entry.resolved.startsWith(`https://registry.npmjs.org/${name}/-/`)) {
      throw new Error(`${name} is not resolved from the npm registry`);
    }
    const manifestPath = path.join(INSTALL, "node_modules", ...name.split("/"), "package.json");
    if (!existsSync(manifestPath)) {
      throw new Error(`${name} is not installed under vectors/sealed-0230; run npm ci there`);
    }
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    if (manifest.version !== LOCKED[name]) throw new Error(`${name} installed version is ${manifest.version}`);
    packages[name] = { version: entry.version, integrity: entry.integrity };
  }
  return packages;
}

// Node's bare-specifier walk from `fromFile`, for this install's manifests.
function resolveBare(fromFile, specifier) {
  let dir = path.dirname(path.resolve(fromFile));
  const root = path.parse(dir).root;
  for (;;) {
    const pkgDir = path.join(dir, "node_modules", ...specifier.split("/"));
    const manifestPath = path.join(pkgDir, "package.json");
    if (existsSync(manifestPath)) {
      const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
      const entry = manifest.exports === undefined ? manifest.main : manifest.exports?.["."]?.import;
      if (typeof entry !== "string") throw new Error(`${specifier} has no single import entry`);
      return insideInstall(path.resolve(pkgDir, entry));
    }
    if (dir === root) break;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error(`cannot resolve ${specifier} from ${fromFile}`);
}

const published = readPublished();
const modules = path.join(INSTALL, "node_modules");
const coseFile = insideInstall(path.join(modules, "@cedulon", "cose", "dist", "index.js"));
const receiptsFile = insideInstall(path.join(modules, "@cedulon", "receipts", "dist", "index.js"));
const hpkeDisclosureFile = insideInstall(path.join(modules, "@cedulon", "disclosure-hpke", "dist", "index.js"));
const hpkeFile = insideInstall(path.join(modules, "hpke", "index.js"));
if (
  resolveBare(receiptsFile, "@cedulon/cose") !== coseFile ||
  resolveBare(hpkeDisclosureFile, "@cedulon/cose") !== coseFile ||
  resolveBare(hpkeDisclosureFile, "@cedulon/receipts") !== receiptsFile ||
  resolveBare(hpkeDisclosureFile, "hpke") !== hpkeFile
) {
  throw new Error("@cedulon/disclosure-hpke and @cedulon/receipts do not resolve the one installed copy of each dependency");
}
const cose = await import(pathToFileURL(coseFile).href);
const receipts = await import(pathToFileURL(receiptsFile).href);
const disclosure = await import(pathToFileURL(hpkeDisclosureFile).href);
const hpke = await import(pathToFileURL(hpkeFile).href);

const NEEDED = {
  "@cedulon/cose": [cose, [
    "verifyHybridEnvelopeWithPair", "createHybridPolicy", "pemSigner", "pemPqSigner", "signCoseSign1",
    "signPqCoseSign1", "decodeCoseSign1", "encodeCbor", "decodeCbor", "cborMap", "mapGet",
  ]],
  "@cedulon/receipts": [receipts, [
    "verifyDisclosureRecordWithPair", "signDisputeOpening", "signDisclosureRecord", "disputeOpeningHash",
    "keyThumbprint", "signHybridBlindedReceipt", "verifyHybridBlindedReceiptStructured",
  ]],
  "@cedulon/disclosure-hpke": [disclosure, [
    "openSealedDisclosure", "openEncrypt0", "sealEncrypt0", "sealDisclosure", "decodeSealedPlaintext",
    "signKemStatement", "checkKemStatement", "signKemKeyStatus", "checkKemKeyStatus", "issuePopChallenge",
    "answerPopChallenge", "acceptPopAnswer", "MemorySenderHistory", "MemoryRecipientHistory",
  ]],
  hpke: [hpke, ["CipherSuite", "KEM_MLKEM1024_P384", "KDF_HKDF_SHA384", "AEAD_AES_256_GCM"]],
};
for (const [name, [mod, exports]] of Object.entries(NEEDED)) {
  for (const exported of exports) {
    if (typeof mod[exported] !== "function") throw new Error(`${name} does not export ${exported}`);
  }
}
if (
  disclosure.CTY_SEALED_DISCLOSURE !== "application/cedulon-sealed-disclosure" ||
  disclosure.COSE_ALG_HPKE_MLKEM1024_P384 !== -65601 ||
  disclosure.HPKE_KEM_MLKEM1024_P384 !== 0x51 ||
  disclosure.HPKE_KDF_HKDF_SHA384 !== 2 ||
  disclosure.HPKE_AEAD_AES_256_GCM !== 2 ||
  disclosure.COSE_HDR_EK !== HDR_EK
) {
  throw new Error("the isolated @cedulon/disclosure-hpke does not name the expected suite, alg and content type");
}

const {
  cborMap, encodeCbor, decodeCbor, mapGet, signCoseSign1, signPqCoseSign1, decodeCoseSign1,
  createHybridPolicy, pemSigner, pemPqSigner, verifyHybridEnvelopeWithPair,
} = cose;
const {
  keyThumbprint, signDisputeOpening, signDisclosureRecord, disputeOpeningHash,
  verifyDisclosureRecordWithPair, signHybridBlindedReceipt, verifyHybridBlindedReceiptStructured,
} = receipts;
const {
  CTY_SEALED_DISCLOSURE, openSealedDisclosure, openEncrypt0, sealEncrypt0, sealDisclosure,
  decodeSealedPlaintext, signKemStatement, checkKemStatement, signKemKeyStatus, checkKemKeyStatus,
  issuePopChallenge, answerPopChallenge, acceptPopAnswer, MemorySenderHistory, MemoryRecipientHistory,
} = disclosure;

const suite = new hpke.CipherSuite(hpke.KEM_MLKEM1024_P384, hpke.KDF_HKDF_SHA384, hpke.AEAD_AES_256_GCM);

function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}
function fromHex(hex) {
  return new Uint8Array(Buffer.from(hex, "hex"));
}
function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}
function hashText(label) {
  return sha256Hex(label);
}
function sameBytes(a, b) {
  return Buffer.from(a).equals(Buffer.from(b));
}

// draft-ietf-hpke-pq-05 Appendix A.6, as hpke-pq-05-a6.txt holds it after its
// source and license notice and one blank line: the archived text's lines
// 2021 to 2324 without the page footer, form feed and page header lines.
// Values are lowercase hex, wrapped over indented lines. The notice repeats
// the source block below and is not read into the vectors.
const A6_HEADING = "A.6.  MLKEM1024-P384, HKDF-SHA384, AES-256-GCM";
const A6_NUMBERS = new Set(["mode", "kem_id", "kdf_id", "aead_id", "sequence number", "L"]);
const A6_SETUP = [
  "mode", "kem_id", "kdf_id", "aead_id", "info", "ikmE", "ikmR", "pkRm", "skRm", "enc",
  "shared_secret", "key", "base_nonce", "exporter_secret",
];
const A6_ENCRYPTION = ["sequence number", "pt", "aad", "nonce", "ct"];
const A6_EXPORT = ["exporter_context", "L", "exported_value"];
function readA6() {
  // A checkout that converts line endings gives CRLF; the pinned hash is of
  // the LF text from the A.6 heading to the end.
  const all = readFileSync(path.join(HERE, A6_FILE), "utf8").replace(/\r\n/g, "\n").split("\n");
  const start = all.indexOf(A6_HEADING);
  if (start < 1 || all[start - 1] !== "" || all.indexOf(A6_HEADING, start + 1) !== -1) {
    throw new Error(`${A6_FILE} does not hold a notice, a blank line and then one A.6 heading`);
  }
  const lines = all.slice(start);
  if (sha256Hex(lines.join("\n")) !== A6_SHA256) throw new Error(`${A6_FILE} is not the copy this generator was written for`);
  const sections = {
    "A.6.1.  Base Setup Information": "setup",
    "A.6.1.1.  Encryptions": "encryptions",
    "A.6.1.2.  Exported Values": "exports",
  };
  const setup = {};
  const encryptions = [];
  const exportsList = [];
  let section = null;
  let entry = null;
  let field = null;
  const fieldsOf = { setup: A6_SETUP, encryptions: A6_ENCRYPTION, exports: A6_EXPORT };
  for (const line of lines.slice(1)) {
    if (line === "") continue;
    if (Object.hasOwn(sections, line)) {
      section = sections[line];
      entry = section === "setup" ? setup : null;
      field = null;
      continue;
    }
    const named = /^  ([A-Za-z_][A-Za-z_ ]*): ([0-9a-f]+)$/.exec(line);
    if (named !== null && section !== null) {
      const [, name, value] = named;
      if (!fieldsOf[section].includes(name)) throw new Error(`${A6_FILE}: ${name} is not a ${section} field`);
      if (section !== "setup" && name === fieldsOf[section][0]) {
        entry = {};
        (section === "encryptions" ? encryptions : exportsList).push(entry);
      }
      if (entry === null || Object.hasOwn(entry, name)) throw new Error(`${A6_FILE}: ${name} out of place`);
      entry[name] = value;
      field = name;
      continue;
    }
    const more = /^ +([0-9a-f]+)$/.exec(line);
    if (more !== null && field !== null && !A6_NUMBERS.has(field)) {
      entry[field] += more[1];
      continue;
    }
    throw new Error(`${A6_FILE}: cannot read ${JSON.stringify(line)}`);
  }
  const shaped = (value, names) => {
    const out = {};
    for (const name of names) {
      if (!Object.hasOwn(value, name)) throw new Error(`${A6_FILE}: ${name} is missing`);
      out[name] = A6_NUMBERS.has(name) ? Number(value[name]) : value[name];
    }
    if (Object.keys(value).length !== names.length) throw new Error(`${A6_FILE}: an entry has extra fields`);
    return out;
  };
  return {
    setup: shaped(setup, A6_SETUP),
    encryptions: encryptions.map((item) => shaped(item, A6_ENCRYPTION)),
    exports: exportsList.map((item) => shaped(item, A6_EXPORT)),
  };
}

// Every value of the copy that hpke 1.1.10 can recompute without the
// deterministic encapsulation: the key pair, the shared secret, each
// plaintext in sequence order, and each exported value.
async function checkA6(a6) {
  const s = a6.setup;
  if (s.mode !== 0 || s.kem_id !== suite.KEM.id || s.kdf_id !== suite.KDF.id || s.aead_id !== suite.AEAD.id) {
    throw new Error("A.6 is not the suite of a sealed disclosure");
  }
  const pair = await suite.DeriveKeyPair(fromHex(s.ikmR), true);
  if (toHex(await suite.SerializePrivateKey(pair.privateKey)) !== s.skRm) throw new Error("A.6 skRm differs");
  if (toHex(await suite.SerializePublicKey(pair.publicKey)) !== s.pkRm) throw new Error("A.6 pkRm differs");
  const kem = hpke.KEM_MLKEM1024_P384();
  const shared = await kem.Decap(fromHex(s.enc), pair.privateKey, pair.publicKey);
  if (toHex(shared) !== s.shared_secret) throw new Error("A.6 shared_secret differs");
  const ctx = await suite.SetupRecipient(pair, fromHex(s.enc), { info: fromHex(s.info) });
  if (a6.encryptions.length !== 10) throw new Error("A.6 does not list ten encryptions");
  for (let i = 0; i < a6.encryptions.length; i += 1) {
    const one = a6.encryptions[i];
    if (one["sequence number"] !== i) throw new Error(`A.6 encryption ${i} is out of sequence`);
    const pt = await ctx.Open(fromHex(one.ct), fromHex(one.aad));
    if (toHex(pt) !== one.pt) throw new Error(`A.6 encryption ${i} does not open to pt`);
  }
  if (a6.exports.length !== 5) throw new Error("A.6 does not list five exported values");
  for (const one of a6.exports) {
    const value = await ctx.Export(fromHex(one.exporter_context), one.L);
    if (toHex(value) !== one.exported_value) throw new Error(`A.6 export ${one.exporter_context} differs`);
  }
}

const a6 = readA6();
await checkA6(a6);
const KAT = {
  source: {
    document: "draft-ietf-hpke-pq-05",
    title: "Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE",
    appendix: "A.6. MLKEM1024-P384, HKDF-SHA384, AES-256-GCM (A.6.1 Base Setup Information, A.6.1.1 Encryptions, A.6.1.2 Exported Values)",
    authors: ["R. Barnes (Cisco)", "D. Connolly (Selkie Cryptography)"],
    date: "6 July 2026",
    url: "https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt",
    textSha256: "c3afa3981c7e2aacac4912a8b58eca14a92a10c66c4fd4e9ff078195a1ac9c5d",
    lines: "2021-2324 of that text, without the page footer, form feed and page header lines; each wrapped value joined",
    suite: { kem: "MLKEM1024-P384", kem_id: 81, kdf: "HKDF-SHA384", kdf_id: 2, aead: "AES-256-GCM", aead_id: 2 },
    checked: "the generator recomputes skRm and pkRm (DeriveKeyPair of ikmR), shared_secret (Decap of enc), each pt (Open of ct with aad, in sequence order) and each exported_value with hpke 1.1.10; ikmE, key, base_nonce, exporter_secret and nonce are copied, not recomputed",
    license: [
      "Copyright (c) 2026 IETF Trust and the persons identified as the document authors. All rights reserved.",
      "This test vector is a Code Component extracted from draft-ietf-hpke-pq-05 and is licensed under the Revised BSD License of the IETF Trust Legal Provisions 5.0, Section 4.c, reproduced in full as Section 4.e allows:",
      "Copyright (c) 2026 IETF Trust and the persons identified as authors of the code. All rights reserved.",
      "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:",
      "- Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.",
      "- Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.",
      "- Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may be used to endorse or promote products derived from this software without specific prior written permission.",
      "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.",
    ],
  },
  ...a6,
};

function edFromSeed(seedHex) {
  const privateKey = createPrivateKey({ key: Buffer.from(ED_PKCS8 + seedHex, "hex"), format: "der", type: "pkcs8" });
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: createPublicKey(privateKey).export({ type: "spki", format: "pem" }).toString(),
  };
}
function mldsaFromSeed(seedHex) {
  const privateKey = createPrivateKey({
    key: Buffer.from(MLDSA87_SEED_PKCS8 + seedHex, "hex"),
    format: "der",
    type: "pkcs8",
  });
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: createPublicKey(privateKey).export({ type: "spki", format: "pem" }).toString(),
  };
}

// The issuer signs the receipts, the opening, the disclosure record and every
// sealed object's envelope; the recipient signs its KEM key statement, status
// and proof of possession; the holder signs each key binding token.
const ISSUER = edFromSeed("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
const HOLDER = edFromSeed("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
const RECIPIENT = edFromSeed("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
const ISSUER_PQ = mldsaFromSeed("01".repeat(32));
const RECIPIENT_PQ = mldsaFromSeed("02".repeat(32));
const issuerSigner = pemSigner(ISSUER.privatePem, ISSUER.publicPem);
const issuerPq = pemPqSigner(ISSUER_PQ.privatePem, ISSUER_PQ.publicPem);
const holderSigner = pemSigner(HOLDER.privatePem, HOLDER.publicPem);
const recipientSigner = pemSigner(RECIPIENT.privatePem, RECIPIENT.publicPem);
const recipientPq = pemPqSigner(RECIPIENT_PQ.privatePem, RECIPIENT_PQ.publicPem);
const issuerThumb = keyThumbprint(ISSUER.publicPem);
const recipientThumb = keyThumbprint(RECIPIENT.publicPem);
const recipientPin = { ed25519Spki: RECIPIENT.publicPem, mlDsa87Spki: RECIPIENT_PQ.publicPem };

const POLICY_CONFIG = {
  mode: "hybrid",
  issuerId: "vectors",
  receiptPairs: [{ ed25519Spki: ISSUER.publicPem, mlDsa87Spki: ISSUER_PQ.publicPem }],
  checkpointPairs: [{ ed25519Spki: ISSUER.publicPem, mlDsa87Spki: ISSUER_PQ.publicPem }],
};
const created = createHybridPolicy(structuredClone(POLICY_CONFIG));
if (!created.ok) throw new Error(`policy: ${created.code}`);
const policy = created.policy;
const pins = { issuerRootPem: [ISSUER.publicPem], payeeRootPem: [], arbiterPem: [] };

// Two blinded receipts. The first redacts every hideable claim and its row
// authorizes amount, disclosed; the second keeps amount clear and its row
// authorizes amount and currency, currency disclosed.
function spendClaims(n) {
  return {
    payer: `payer-${n}`,
    payee: `payee-${n}`,
    amount: n === 1 ? "1250" : "7",
    currency: n === 1 ? "USD" : "EUR",
    policyHash: hashText("cedulon/appendix-policy"),
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: `ref-${n}`,
    timestampMs: CREATED_MS - 60000 * (3 - n),
    nonce: `n${String(n).padStart(15, "0")}`,
    prevReceiptHash: null,
    outcome: "settled",
  };
}
const RECEIPT_PLAN = [
  { n: 1, redactable: HIDEABLE, row: ["amount"], disclose: ["amount"] },
  { n: 2, redactable: HIDEABLE.filter((name) => name !== "amount"), row: ["amount", "currency"], disclose: ["currency"] },
];
function disclosureFor(issued, name) {
  const found = issued.disclosures.filter((item) => {
    const decoded = decodeCbor(item);
    return Array.isArray(decoded) && decoded.length === 3 && decoded[2] === CLAIM_KEYS[name];
  });
  if (found.length !== 1) throw new Error(`no single disclosure for ${name}`);
  return found[0];
}
const issuedReceipts = RECEIPT_PLAN.map((plan) => {
  const issued = signHybridBlindedReceipt(spendClaims(plan.n), issuerSigner, HOLDER.publicPem, issuerPq, {
    redactable: plan.redactable,
  });
  return { plan, issued, disclosures: plan.disclose.map((name) => disclosureFor(issued, name)) };
});
const held = issuedReceipts.map((item) => item.issued.receiptHash);

const opening = signDisputeOpening({
  disputeId: DISPUTE_ID,
  receiptHashes: [...held],
  opener: issuerThumb,
  parties: [issuerThumb, recipientThumb],
  claims: issuedReceipts.map((item) => ({ receiptHash: item.issued.receiptHash, claims: [...item.plan.row] })),
  checks: ["totals"],
}, issuerSigner);
const openingHash = disputeOpeningHash(opening);
const record = signDisclosureRecord({
  disputeId: DISPUTE_ID,
  recipient: recipientThumb,
  receiptHashes: [...held],
  claims: issuedReceipts.map((item) => ({ receiptHash: item.issued.receiptHash, claims: [...item.plan.row] })),
  createdMs: CREATED_MS,
  retentionUntilMs: UNTIL_MS,
  openingHash,
}, issuerSigner, issuerPq);

// The record's facts come only from a successful verification of the record.
const verified = verifyDisclosureRecordWithPair(record, opening, policy, pins, held);
if (!verified.ok) throw new Error(`the disclosure record does not verify: ${verified.code}`);
const recordFacts = {
  recipient: verified.claims.recipient,
  disclosureRecordHash: verified.disclosureHash,
  receiptHashes: [...verified.claims.receiptHashes],
  claims: verified.claims.claims.map((row) => ({ receiptHash: row.receiptHash, claims: [...row.claims] })),
  pair: verified.pair,
};
const pairPems = {
  ed25519Spki: verified.pair.edKey.export({ type: "spki", format: "pem" }).toString(),
  mlDsa87Spki: verified.pair.pqKey.export({ type: "spki", format: "pem" }).toString(),
};
const pairDer = {
  ed: new Uint8Array(verified.pair.edKey.export({ type: "spki", format: "der" })),
  pq: new Uint8Array(verified.pair.pqKey.export({ type: "spki", format: "der" })),
};
if (pairPems.ed25519Spki !== ISSUER.publicPem || pairPems.mlDsa87Spki !== ISSUER_PQ.publicPem) {
  throw new Error("the record verified under a pair other than the issuer's");
}
// @cedulon/receipts keeps a record's receiptHashes sorted, so which receipt
// is first depends on the salts. Every later step follows the verified order.
if (
  recordFacts.recipient !== recipientThumb ||
  recordFacts.receiptHashes.length !== held.length ||
  held.some((hash) => !recordFacts.receiptHashes.includes(hash))
) {
  throw new Error("the verified record does not name the recipient and the two receipts");
}
const issuedByHash = new Map(issuedReceipts.map((item) => [item.issued.receiptHash, item]));
const recordHash = fromHex(recordFacts.disclosureRecordHash);

// The recipient's MLKEM1024-P384 key pair: DeriveKeyPair of the SHA-256 of
// the seed label. The private key is the 32-octet seed SerializePrivateKey
// writes; the recipient history holds the pairing as plain data.
const recipientIkm = createHash("sha256").update(RECIPIENT_SEED_LABEL, "utf8").digest();
const kemPair = await suite.DeriveKeyPair(new Uint8Array(recipientIkm), true);
const kemPrivateKey = await suite.SerializePrivateKey(kemPair.privateKey);
const kemPublicKey = await suite.SerializePublicKey(kemPair.publicKey);
if (kemPrivateKey.length !== 32 || kemPublicKey.length !== 1665) throw new Error("the recipient KEM key has the wrong size");
const kemKeyHash = createHash("sha256").update(kemPublicKey).digest();
const recipientHistory = MemoryRecipientHistory.importData({
  version: 1,
  keys: [{ kemKeyHash: toHex(kemKeyHash), disputeId: DISPUTE_ID, openingHash }],
  revocations: [],
});
if (!recipientHistory.ok) throw new Error(`recipient history: ${recipientHistory.code}`);

const signedStatement = signKemStatement({
  thumbprint: recipientThumb,
  kemSuite: 0x51,
  kemPublicKey,
  disputeId: DISPUTE_ID,
  openingHash: fromHex(openingHash),
  notAfterMs: NOT_AFTER_MS,
  destroyByMs: UNTIL_MS,
}, recipientSigner, recipientPq);
if (!signedStatement.ok) throw new Error(`KEM key statement: ${signedStatement.code}`);
const kemStatement = signedStatement.statement;
const statementOptions = {
  pins: [recipientPin],
  recipient: recordFacts.recipient,
  disputeId: DISPUTE_ID,
  openingHash: fromHex(openingHash),
  recordRetentionUntilMs: UNTIL_MS,
  recipientRetentionUntilMs: UNTIL_MS,
  now: NOW_MS,
};
const checkedStatement = checkKemStatement(kemStatement, statementOptions);
if (!checkedStatement.ok) throw new Error(`checkKemStatement: ${checkedStatement.code}`);
const statement = checkedStatement.statement;
const kemStatementHash = toHex(statement.kemStatementHash);
if (kemStatementHash !== sha256Hex(fromHex(kemStatement.receipt.coseHex))) {
  throw new Error("kemStatementHash is not the SHA-256 of the statement's classic half");
}

// The sender's proof of possession and status, then the seal.
const senderHistory = new MemorySenderHistory();
const issuedChallenge = await issuePopChallenge(senderHistory, { statement, senderThumbprint: issuerThumb, now: NOW_MS });
if (!issuedChallenge.ok) throw new Error(`issuePopChallenge: ${issuedChallenge.code}`);
const answer = await answerPopChallenge(recipientHistory.history, issuedChallenge.challenge, {
  statement: kemStatement,
  pin: recipientPin,
  kemPrivateKey,
  signer: recipientSigner,
  pqSigner: recipientPq,
});
if (!answer.ok) throw new Error(`answerPopChallenge: ${answer.code}`);
const accepted = await acceptPopAnswer(senderHistory, answer.answer, { statement, now: NOW_MS });
if (!accepted.ok) throw new Error(`acceptPopAnswer: ${accepted.code}`);
const signedStatus = signKemKeyStatus({ kemKeyHash, status: "valid", checkedAtMs: NOW_MS }, recipientSigner, recipientPq);
if (!signedStatus.ok) throw new Error(`signKemKeyStatus: ${signedStatus.code}`);
const status = await checkKemKeyStatus(senderHistory, signedStatus.status, { statement, now: NOW_MS });
if (!status.ok) throw new Error(`checkKemKeyStatus: ${status.code}`);
const sealedResult = await sealDisclosure(senderHistory, {
  record: { ...recordFacts, retentionUntilMs: UNTIL_MS },
  disputeId: DISPUTE_ID,
  openingHash,
  recipientRetentionUntilMs: UNTIL_MS,
  receipts: recordFacts.receiptHashes.map((hash) => ({
    receiptHash: hash,
    issued: issuedByHash.get(hash).issued.issued,
    pqCoseHex: issuedByHash.get(hash).issued.pqCoseHex,
    disclosures: issuedByHash.get(hash).disclosures,
  })),
  receiptPolicy: policy,
  holder: holderSigner,
  kemStatement,
  kemPins: [recipientPin],
  status: status.status,
  signer: issuerSigner,
  pqSigner: issuerPq,
  clock: () => NOW_MS,
});
if (!sealedResult.ok) throw new Error(`sealDisclosure: ${sealedResult.code}: ${sealedResult.detail}`);
const sealed = sealedResult.sealed.map((item) => structuredClone(item));
if (sealed.length !== 2) throw new Error(`sealDisclosure returned ${sealed.length} objects`);

function openInput(objects) {
  return {
    record: recordFacts,
    recordPolicy: policy,
    receiptPolicy: policy,
    kemStatementHash,
    recipientPrivateKey: kemPrivateKey,
    sealed: objects,
  };
}

// One object on its own: its envelope under the record's pair, then
// COSE_Encrypt0 for the listed receipt at `index`, then the presentation.
async function openOne(object, index) {
  const kept = { payload: null };
  const envelope = verifyHybridEnvelopeWithPair(object, policy, "receipt", CTY_SEALED_DISCLOSURE, (payload) => {
    kept.payload = new Uint8Array(payload);
    return null;
  });
  if (!envelope.ok) throw new Error(`sealed[${index}] envelope: ${envelope.code}`);
  const ed = new Uint8Array(envelope.pair.edKey.export({ type: "spki", format: "der" }));
  const pq = new Uint8Array(envelope.pair.pqKey.export({ type: "spki", format: "der" }));
  if (!sameBytes(ed, pairDer.ed) || !sameBytes(pq, pairDer.pq)) throw new Error(`sealed[${index}] is not signed by the record's pair`);
  const receiptHash = recordFacts.receiptHashes[index];
  const opened = await openEncrypt0(kept.payload, {
    recipientPrivateKey: kemPrivateKey,
    kid: recordFacts.recipient,
    kemStatementHash: fromHex(kemStatementHash),
    receiptHash: fromHex(receiptHash),
    externalAad: recordHash,
  });
  if (!opened.ok) throw new Error(`sealed[${index}] does not open: ${opened.code}`);
  const decoded = decodeSealedPlaintext(opened.plaintext);
  if (!decoded.ok) throw new Error(`sealed[${index}] plaintext: ${decoded.code}`);
  const presented = verifyHybridBlindedReceiptStructured(
    { hybrid: 1, receipt: { coseHex: toHex(decoded.presentation) }, pqCoseHex: toHex(decoded.pqHalf) },
    policy,
    recordFacts.recipient,
  );
  if (!presented.ok) throw new Error(`sealed[${index}] presentation: ${presented.code}`);
  if (presented.receiptHash !== receiptHash) throw new Error(`sealed[${index}] holds another receipt than ${receiptHash}`);
  return { payload: kept.payload, plaintext: opened.plaintext, claims: presented.claims };
}

const own = [];
for (let i = 0; i < sealed.length; i += 1) own.push(await openOne(sealed[i], i));
const openedAll = await openSealedDisclosure(openInput(sealed));
if (!openedAll.ok) throw new Error(`openSealedDisclosure: ${openedAll.code}: ${openedAll.detail}`);
const openedReceipts = openedAll.receipts.map((item) => ({
  receiptHash: item.receiptHash,
  claims: item.claims.map((claim) => ({ name: claim.name, key: claim.key, value: claim.value, disclosed: claim.disclosed })),
}));
for (let i = 0; i < openedReceipts.length; i += 1) {
  const fromOwn = own[i].claims.map((claim) => ({ name: claim.name, key: claim.key, value: claim.value, disclosed: claim.disclosed }));
  if (openedReceipts[i].receiptHash !== recordFacts.receiptHashes[i] || JSON.stringify(fromOwn) !== JSON.stringify(openedReceipts[i].claims)) {
    throw new Error(`receipt ${i} opened on its own differs from openSealedDisclosure`);
  }
}

// The negative cases change the second object only; the first opens.
function envelope(payload) {
  const classic = signCoseSign1(payload, issuerSigner, CTY_SEALED_DISCLOSURE);
  const pq = signPqCoseSign1(classic, issuerPq, CTY_SEALED_DISCLOSURE);
  return { hybrid: 1, receipt: { coseHex: toHex(classic) }, pqCoseHex: toHex(pq) };
}
function protectedHeader(alg, kid, statementHash, receiptHash) {
  return encodeCbor(cborMap([
    [HDR_ALG, alg],
    [HDR_KID, new Uint8Array(Buffer.from(kid, "utf8"))],
    [HDR_KEM_STATEMENT_HASH, statementHash],
    [HDR_RECEIPT_HASH, receiptHash],
  ]));
}
const second = own[1];
const [secondProtected, secondUnprotected, secondCiphertext] = decodeCbor(second.payload);
const secondEk = mapGet(secondUnprotected, HDR_EK);
const secondReceipt = fromHex(recordFacts.receiptHashes[1]);
if (!sameBytes(secondProtected, protectedHeader(-65601, recordFacts.recipient, fromHex(kemStatementHash), secondReceipt))) {
  throw new Error("the protected header this generator writes is not the one sealEncrypt0 wrote");
}
async function resealed(over) {
  const input = {
    plaintext: second.plaintext,
    recipientPublicKey: kemPublicKey,
    kid: recordFacts.recipient,
    kemStatementHash: fromHex(kemStatementHash),
    receiptHash: secondReceipt,
    externalAad: recordHash,
    ...over,
  };
  const out = await sealEncrypt0(input);
  if (!out.ok) throw new Error(`sealEncrypt0: ${out.code}`);
  return envelope(out.encrypt0);
}
async function sealedUnderAlg(alg) {
  const header = protectedHeader(alg, recordFacts.recipient, fromHex(kemStatementHash), secondReceipt);
  const aad = encodeCbor(["Encrypt0", header, recordHash]);
  const key = await suite.DeserializePublicKey(kemPublicKey);
  const out = await suite.Seal(key, second.plaintext, { aad, info: new Uint8Array(0) });
  return envelope(encodeCbor([header, cborMap([[HDR_EK, out.encapsulatedSecret]]), out.ciphertext]));
}
const flipped = new Uint8Array(secondCiphertext);
flipped[flipped.length - 1] ^= 0x01;

const NEGATIVES = [
  ["neg-pq-absent", "the second object's envelope has no ML-DSA-87 half (pqCoseHex absent)", "pq-signature-missing",
    { hybrid: 1, receipt: { coseHex: sealed[1].receipt.coseHex } }],
  ["neg-ciphertext", "the last octet of the second object's ciphertext (the AES-256-GCM tag) flipped, envelope signed again", "disclosure-open-failed",
    envelope(encodeCbor([secondProtected, cborMap([[HDR_EK, secondEk]]), flipped]))],
  ["neg-aad", "the second object sealed with another record's hash as external_aad", "disclosure-open-failed",
    await resealed({ externalAad: fromHex(hashText("another disclosure record")) })],
  ["neg-kid", "the second object's kid is the issuer's thumbprint, not the record's recipient", "disclosure-kid",
    await resealed({ kid: issuerThumb })],
  ["neg-statement-hash", "the second object names another KEM key statement hash", "disclosure-statement-hash",
    await resealed({ kemStatementHash: fromHex(hashText("another kem key statement")) })],
  ["neg-alg", "the second object's protected alg is A256GCM (3), not -65601; sealed with that header", "disclosure-alg",
    await sealedUnderAlg(ALG_A256GCM)],
  ["neg-detached", "the second object's ciphertext is nil (detached), envelope signed again", "disclosure-encoding",
    envelope(encodeCbor([secondProtected, cborMap([[HDR_EK, secondEk]]), null]))],
];

const cases = [{
  id: "positive",
  note: "two receipts, two sealed objects in the order of the record's receiptHashes; each opens on its own",
  sealed,
  expected: {
    verdict: "opened",
    receipts: openedReceipts,
    plaintexts: own.map((item) => toHex(item.plaintext)),
  },
}];
for (const [id, note, code, changed] of NEGATIVES) {
  const objects = [sealed[0], changed];
  const result = await openSealedDisclosure(openInput(objects));
  if (result.ok || result.code !== code) {
    throw new Error(`${id}: ${result.ok ? "opened" : `${result.code}: ${result.detail}`}, expected ${code}`);
  }
  if (!result.detail.startsWith("sealed[1]: ")) throw new Error(`${id}: refused at ${result.detail}`);
  cases.push({ id, note, sealed: objects, expected: { verdict: "refused", code } });
}

const file = {
  format: "cedulon-verifier-vectors/sealed/1",
  reference: {
    packages: published,
    signatures: "HPKE encapsulation, SD-CWT salts, the key binding token cti and ML-DSA-87 signing are randomized, so regenerating changes those bytes and not the case ids, verdicts, codes, opened claims or plaintext lengths",
  },
  suite: {
    kem: "MLKEM1024-P384",
    kem_id: 81,
    kdf: "HKDF-SHA384",
    kdf_id: 2,
    aead: "AES-256-GCM",
    aead_id: 2,
    mode: 0,
    info: "",
    coseAlg: -65601,
  },
  kat: KAT,
  policy: POLICY_CONFIG,
  keys: {
    issuer: { ed25519Spki: ISSUER.publicPem, mlDsa87Spki: ISSUER_PQ.publicPem },
    recipient: { ed25519Spki: RECIPIENT.publicPem, mlDsa87Spki: RECIPIENT_PQ.publicPem },
    holder: { ed25519Spki: HOLDER.publicPem },
    seeds: "Ed25519 RFC 8032 section 7.1 test 1 (issuer), test 2 (holder) and test 3 (recipient); ML-DSA-87 seed 0x01 repeated (issuer) and 0x02 repeated (recipient)",
  },
  recipient: {
    seedLabel: RECIPIENT_SEED_LABEL,
    derivation: "ikm is the SHA-256 of the UTF-8 seed label; (privateKey, publicKey) = DeriveKeyPair(ikm) of MLKEM1024-P384, serialized. This differs from Cedulon's interop/pq/v2, which uses the SHA-256 of the UTF-8 label directly as the private seed; each data set opens only with its own derivation, so an implementation must follow this one",
    ikm: toHex(recipientIkm),
    privateKey: toHex(kemPrivateKey),
    publicKey: toHex(kemPublicKey),
    kemStatement,
    kemStatementHash,
  },
  opening,
  disclosure: record,
  heldReceiptHashes: [...recordFacts.receiptHashes],
  record: {
    recipient: recordFacts.recipient,
    disclosureRecordHash: recordFacts.disclosureRecordHash,
    receiptHashes: recordFacts.receiptHashes,
    claims: recordFacts.claims,
    pair: pairPems,
  },
  cases,
};
writeFileSync(new URL("./sealed-v1.json", import.meta.url), JSON.stringify(file, null, 2) + "\n");
for (const row of cases) console.log(`${row.id} ${JSON.stringify(row.expected.verdict === "opened" ? { verdict: "opened" } : row.expected)}`);
console.log(`${cases.length} cases`);
