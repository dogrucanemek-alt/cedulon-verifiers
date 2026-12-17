// Generates sealed-v2.json from the published Cedulon 0.25.0 packages: six
// sealed disclosure cases that @cedulon/disclosure-hpke opens or refuses.
// The packages are installed under vectors/sealed-0250 and are never resolved
// from vectors/package.json. Two groups, each one disclosure record listing
// one receipt. The holder group names claim -71101 and is sealed as the
// compact triple. The classic group names no such claim and is the two-element
// plaintext. HPKE encapsulation, the SD-CWT salts, the key binding token's cti
// and ML-DSA-87 signing are randomized, so regenerating changes those bytes;
// the case ids, verdicts, refusal codes, opened claims and plaintext lengths stay.
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const INSTALL = path.join(HERE, "sealed-0250");
const DIRECT = ["@cedulon/cose", "@cedulon/disclosure-hpke", "@cedulon/receipts"];
// Every package the lockfile holds, at the version it must hold.
const LOCKED = {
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
const ED_PKCS8 = "302e020100300506032b657004220420";
const MLDSA87_SEED_PKCS8 = "3034020100300b060960864801650304031304228020";
const CREATED_MS = 1700000000000;
const NOW_MS = 1700000060000;
const NOT_AFTER_MS = 1700003600000;
const UNTIL_MS = 1700086400000;
const RECIPIENT_SEED_LABEL = "cedulon-verifiers sealed-v2 recipient MLKEM1024-P384";
const CLAIM_KEYS = { payer: -70001, payee: -70002, amount: -70003, currency: -70004, x402PaymentRef: -70008 };
const HIDEABLE = ["payer", "payee", "amount", "currency", "x402PaymentRef"];
const SIGNATURES_NOTE = "HPKE encapsulation, SD-CWT salts, the key binding token cti and ML-DSA-87 signing are randomized, so regenerating changes those bytes and not the case ids, verdicts, codes, opened claims or plaintext lengths";

if (process.argv.length > 2) {
  console.error("usage: node generate-sealed-v2.mjs");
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
    throw new Error("vectors/sealed-0250 is not installed; run npm ci in that directory");
  }
  const lock = JSON.parse(readFileSync(lockPath, "utf8"));
  const root = lock.packages?.[""]?.dependencies ?? {};
  const rootNames = sortedNames(Object.keys(root));
  if (rootNames.join(",") !== DIRECT.join(",") || DIRECT.some((name) => root[name] !== "0.25.0")) {
    throw new Error("vectors/sealed-0250 does not depend on exactly @cedulon/cose, @cedulon/disclosure-hpke and @cedulon/receipts 0.25.0");
  }
  const lockedNames = sortedNames(
    Object.keys(lock.packages ?? {})
      .filter((key) => key !== "")
      .map((key) => {
        if (!key.startsWith("node_modules/") || key.slice("node_modules/".length).includes("node_modules/")) {
          throw new Error(`vectors/sealed-0250 locks a nested package ${key}`);
        }
        return key.slice("node_modules/".length);
      }),
  );
  const wantNames = sortedNames(Object.keys(LOCKED));
  if (lockedNames.join(",") !== wantNames.join(",")) {
    throw new Error(`vectors/sealed-0250 locks ${lockedNames.join(", ") || "no packages"}`);
  }
  const packages = {};
  for (const name of wantNames) {
    const entry = lock.packages[`node_modules/${name}`];
    if (entry.version !== LOCKED[name]) {
      throw new Error(`${name} is not pinned to ${LOCKED[name]} in vectors/sealed-0250/package-lock.json`);
    }
    if (typeof entry.integrity !== "string" || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(entry.integrity)) {
      throw new Error(`${name} has no sha512 registry integrity`);
    }
    if (typeof entry.resolved !== "string" || !entry.resolved.startsWith(`https://registry.npmjs.org/${name}/-/`)) {
      throw new Error(`${name} is not resolved from the npm registry`);
    }
    const manifestPath = path.join(INSTALL, "node_modules", ...name.split("/"), "package.json");
    if (!existsSync(manifestPath)) {
      throw new Error(`${name} is not installed under vectors/sealed-0250; run npm ci there`);
    }
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    if (manifest.version !== LOCKED[name]) throw new Error(`${name} installed version is ${manifest.version}`);
    packages[name] = { version: entry.version, integrity: entry.integrity };
  }
  return packages;
}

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
const plaintextFile = insideInstall(path.join(modules, "@cedulon", "disclosure-hpke", "dist", "plaintext.js"));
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
const plaintextMod = await import(pathToFileURL(plaintextFile).href);
const hpke = await import(pathToFileURL(hpkeFile).href);

const NEEDED = {
  "@cedulon/cose": [cose, [
    "verifyHybridEnvelopeWithPair", "createHybridPolicy", "pemSigner", "pemPqSigner", "signCoseSign1",
    "signPqCoseSign1", "encodeCbor", "decodeCbor", "cborMap", "mapGet",
  ]],
  "@cedulon/receipts": [receipts, [
    "verifyDisclosureRecordWithPair", "signDisputeOpening", "signDisclosureRecord", "disputeOpeningHash",
    "keyThumbprint", "signHybridBlindedReceipt", "signHybridHolderBlindedReceipt", "presentHybridBlindedReceipt",
  ]],
  "@cedulon/disclosure-hpke": [disclosure, [
    "openSealedDisclosure", "openEncrypt0", "sealEncrypt0", "sealDisclosure", "decodeSealedPlaintext",
    "encodeSealedPlaintext",
    "signKemStatement", "checkKemStatement", "signKemKeyStatus", "checkKemKeyStatus", "issuePopChallenge",
    "answerPopChallenge", "acceptPopAnswer", "MemorySenderHistory", "MemoryRecipientHistory",
    "LABEL_PRESENTATION", "LABEL_PAD", "SEALED_PLAINTEXT_MAX", "CTY_SEALED_DISCLOSURE",
  ]],
};
for (const [name, [mod, exports]] of Object.entries(NEEDED)) {
  for (const exported of exports) {
    if (mod[exported] === undefined) throw new Error(`${name} does not export ${exported}`);
  }
}
for (const exported of ["sealedPadLength", "issuedNamesHolderPq", "presentationNamesHolderPq"]) {
  if (typeof plaintextMod[exported] !== "function") {
    throw new Error(`@cedulon/disclosure-hpke plaintext.js does not export ${exported}`);
  }
}
if (
  disclosure.CTY_SEALED_DISCLOSURE !== "application/cedulon-sealed-disclosure" ||
  disclosure.COSE_ALG_HPKE_MLKEM1024_P384 !== -65601 ||
  disclosure.HPKE_KEM_MLKEM1024_P384 !== 0x51 ||
  disclosure.LABEL_PRESENTATION !== -71011 ||
  disclosure.LABEL_PAD !== -71012 ||
  disclosure.SEALED_PLAINTEXT_MAX !== 14336
) {
  throw new Error("the isolated @cedulon/disclosure-hpke does not name the expected suite, labels and bound");
}

const {
  encodeCbor, decodeCbor, cborMap, mapGet, signCoseSign1, signPqCoseSign1,
  createHybridPolicy, pemSigner, pemPqSigner,
} = cose;
const {
  keyThumbprint, signDisputeOpening, signDisclosureRecord, disputeOpeningHash,
  verifyDisclosureRecordWithPair, signHybridBlindedReceipt, signHybridHolderBlindedReceipt,
  presentHybridBlindedReceipt,
} = receipts;
const {
  CTY_SEALED_DISCLOSURE, openSealedDisclosure, openEncrypt0, sealEncrypt0, sealDisclosure,
  decodeSealedPlaintext, encodeSealedPlaintext,
  signKemStatement, checkKemStatement, signKemKeyStatus, checkKemKeyStatus,
  issuePopChallenge, answerPopChallenge, acceptPopAnswer, MemorySenderHistory, MemoryRecipientHistory,
  LABEL_PRESENTATION, LABEL_PAD, SEALED_PLAINTEXT_MAX,
} = disclosure;
const { sealedPadLength, issuedNamesHolderPq, presentationNamesHolderPq } = plaintextMod;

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
function headLength(n) {
  if (n < 24) return 1;
  if (n < 0x100) return 2;
  if (n < 0x10000) return 3;
  if (n < 0x100000000) return 5;
  return 9;
}
// The map without the pad bstr. A third argument is the holder half.
function unpaddedLength(presentationLength, pqHalfLength, holderLength) {
  const two = 1 + 5 + 1 + headLength(presentationLength) + presentationLength + headLength(pqHalfLength) + pqHalfLength + 5;
  if (holderLength === undefined) return two;
  return two + headLength(holderLength) + holderLength;
}
function fail(result, what) {
  const detail = result.detail === undefined ? "" : `: ${result.detail}`;
  throw new Error(`${what}: ${result.code}${detail}`);
}
function claimList(claims) {
  return claims.map((claim) => ({ name: claim.name, key: claim.key, value: claim.value, disclosed: claim.disclosed }));
}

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

const ISSUER = edFromSeed("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
const HOLDER = edFromSeed("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
const RECIPIENT = edFromSeed("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
const FOREIGN_HOLDER = edFromSeed("05".repeat(32));
const ISSUER_PQ = mldsaFromSeed("01".repeat(32));
const RECIPIENT_PQ = mldsaFromSeed("02".repeat(32));
const HOLDER_PQ = mldsaFromSeed("03".repeat(32));
const FOREIGN_PQ = mldsaFromSeed("04".repeat(32));
const issuerSigner = pemSigner(ISSUER.privatePem, ISSUER.publicPem);
const issuerPq = pemPqSigner(ISSUER_PQ.privatePem, ISSUER_PQ.publicPem);
const holderSigner = pemSigner(HOLDER.privatePem, HOLDER.publicPem);
const holderPq = pemPqSigner(HOLDER_PQ.privatePem, HOLDER_PQ.publicPem);
const foreignSigner = pemSigner(FOREIGN_HOLDER.privatePem, FOREIGN_HOLDER.publicPem);
const foreignPq = pemPqSigner(FOREIGN_PQ.privatePem, FOREIGN_PQ.publicPem);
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

function spendClaims(nonce, amount, currency, ref) {
  return {
    payer: `payer-${ref}`,
    payee: `payee-${ref}`,
    amount,
    currency,
    policyHash: hashText("cedulon/appendix-policy"),
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: `ref-${ref}`,
    timestampMs: CREATED_MS - 120000,
    nonce,
    prevReceiptHash: null,
    outcome: "settled",
  };
}
function disclosureFor(issued, name) {
  const found = issued.disclosures.filter((item) => {
    const decoded = decodeCbor(item);
    return Array.isArray(decoded) && decoded.length === 3 && decoded[2] === CLAIM_KEYS[name];
  });
  if (found.length !== 1) throw new Error(`no single disclosure for ${name}`);
  return found[0];
}
function issueHolder(nonce, amount, currency, ref, holder, redactable, disclose) {
  const issued = signHybridHolderBlindedReceipt(
    spendClaims(nonce, amount, currency, ref),
    issuerSigner,
    { ed25519Spki: holder.ed.publicPem, mlDsa87Spki: holder.pq.publicPem },
    issuerPq,
    { redactable },
  );
  if (!issuedNamesHolderPq(issued.issued)) throw new Error(`${ref} issued payload does not name claim -71101`);
  return { issued, disclosures: disclose.map((name) => disclosureFor(issued, name)), hash: issued.receiptHash };
}
function issueClassic(nonce, amount, currency, ref, redactable, disclose) {
  const issued = signHybridBlindedReceipt(
    spendClaims(nonce, amount, currency, ref),
    issuerSigner,
    HOLDER.publicPem,
    issuerPq,
    { redactable },
  );
  if (issuedNamesHolderPq(issued.issued)) throw new Error(`${ref} issued payload names claim -71101`);
  return { issued, disclosures: disclose.map((name) => disclosureFor(issued, name)), hash: issued.receiptHash };
}

const listedHolder = issueHolder(
  "n000000000000001", "1250", "USD", "holder",
  { ed: HOLDER, pq: HOLDER_PQ }, HIDEABLE, ["amount"],
);
const foreignHolder = issueHolder(
  "n000000000000002", "9", "EUR", "foreign",
  { ed: FOREIGN_HOLDER, pq: FOREIGN_PQ }, HIDEABLE, ["amount"],
);
const classicReceipt = issueClassic(
  "n000000000000003", "7", "EUR", "classic",
  HIDEABLE.filter((name) => name !== "amount"), ["currency"],
);
if (foreignHolder.hash === listedHolder.hash) throw new Error("the foreign receipt is the listed receipt");

const foreignPresented = presentHybridBlindedReceipt(
  foreignHolder.issued.issued,
  foreignHolder.disclosures,
  foreignSigner,
  foreignPq,
  { aud: recipientThumb },
);
const foreignHolderHalf = fromHex(foreignPresented.holderPqCoseHex);
if (foreignHolderHalf.length === 0) throw new Error("the foreign holder half is empty");

const recipientIkm = createHash("sha256").update(RECIPIENT_SEED_LABEL, "utf8").digest();
const kemPair = await suite.DeriveKeyPair(new Uint8Array(recipientIkm), true);
const kemPrivateKey = await suite.SerializePrivateKey(kemPair.privateKey);
const kemPublicKey = await suite.SerializePublicKey(kemPair.publicKey);
if (kemPrivateKey.length !== 32 || kemPublicKey.length !== 1665) throw new Error("the recipient KEM key has the wrong size");

// One disclosure record listing one receipt, then the seal under this group's opening.
async function sealGroup(disputeId, item, rowClaims, holderPqSigner) {
  const opening = signDisputeOpening({
    disputeId,
    receiptHashes: [item.hash],
    opener: issuerThumb,
    parties: [issuerThumb, recipientThumb],
    claims: [{ receiptHash: item.hash, claims: [...rowClaims] }],
    checks: ["totals"],
  }, issuerSigner);
  const openingHash = disputeOpeningHash(opening);
  const record = signDisclosureRecord({
    disputeId,
    recipient: recipientThumb,
    receiptHashes: [item.hash],
    claims: [{ receiptHash: item.hash, claims: [...rowClaims] }],
    createdMs: CREATED_MS,
    retentionUntilMs: UNTIL_MS,
    openingHash,
  }, issuerSigner, issuerPq);
  const verified = verifyDisclosureRecordWithPair(record, opening, policy, pins, [item.hash]);
  if (!verified.ok) fail(verified, `${disputeId} disclosure`);
  const recordFacts = {
    recipient: verified.claims.recipient,
    disclosureRecordHash: verified.disclosureHash,
    receiptHashes: [...verified.claims.receiptHashes],
    claims: verified.claims.claims.map((row) => ({ receiptHash: row.receiptHash, claims: [...row.claims] })),
    pair: verified.pair,
  };
  if (recordFacts.receiptHashes.length !== 1 || recordFacts.receiptHashes[0] !== item.hash) {
    throw new Error(`${disputeId} does not list its one receipt`);
  }
  if (recordFacts.receiptHashes.includes(foreignHolder.hash)) {
    throw new Error(`${disputeId} lists the foreign receipt`);
  }
  const pairPems = {
    ed25519Spki: verified.pair.edKey.export({ type: "spki", format: "pem" }).toString(),
    mlDsa87Spki: verified.pair.pqKey.export({ type: "spki", format: "pem" }).toString(),
  };
  if (pairPems.ed25519Spki !== ISSUER.publicPem || pairPems.mlDsa87Spki !== ISSUER_PQ.publicPem) {
    throw new Error(`${disputeId} verified under a pair other than the issuer's`);
  }

  const kemKeyHash = createHash("sha256").update(kemPublicKey).digest();
  const recipientHistory = MemoryRecipientHistory.importData({
    version: 1,
    keys: [{ kemKeyHash: toHex(kemKeyHash), disputeId, openingHash }],
    revocations: [],
  });
  if (!recipientHistory.ok) fail(recipientHistory, `${disputeId} recipient history`);
  const signedStatement = signKemStatement({
    thumbprint: recipientThumb,
    kemSuite: 0x51,
    kemPublicKey,
    disputeId,
    openingHash: fromHex(openingHash),
    notAfterMs: NOT_AFTER_MS,
    destroyByMs: UNTIL_MS,
  }, recipientSigner, recipientPq);
  if (!signedStatement.ok) fail(signedStatement, `${disputeId} KEM key statement`);
  const kemStatement = signedStatement.statement;
  const statementOptions = {
    pins: [recipientPin],
    recipient: recordFacts.recipient,
    disputeId,
    openingHash: fromHex(openingHash),
    recordRetentionUntilMs: UNTIL_MS,
    recipientRetentionUntilMs: UNTIL_MS,
    now: NOW_MS,
  };
  const checkedStatement = checkKemStatement(kemStatement, statementOptions);
  if (!checkedStatement.ok) fail(checkedStatement, `${disputeId} checkKemStatement`);
  const statement = checkedStatement.statement;
  const kemStatementHash = toHex(statement.kemStatementHash);
  if (kemStatementHash !== sha256Hex(fromHex(kemStatement.receipt.coseHex))) {
    throw new Error(`${disputeId} kemStatementHash is not the SHA-256 of the statement's classic half`);
  }

  const senderHistory = new MemorySenderHistory();
  const issuedChallenge = await issuePopChallenge(senderHistory, { statement, senderThumbprint: issuerThumb, now: NOW_MS });
  if (!issuedChallenge.ok) fail(issuedChallenge, `${disputeId} issuePopChallenge`);
  const answer = await answerPopChallenge(recipientHistory.history, issuedChallenge.challenge, {
    statement: kemStatement,
    pin: recipientPin,
    kemPrivateKey,
    signer: recipientSigner,
    pqSigner: recipientPq,
  });
  if (!answer.ok) fail(answer, `${disputeId} answerPopChallenge`);
  const accepted = await acceptPopAnswer(senderHistory, answer.answer, { statement, now: NOW_MS });
  if (!accepted.ok) fail(accepted, `${disputeId} acceptPopAnswer`);
  const signedStatus = signKemKeyStatus({ kemKeyHash, status: "valid", checkedAtMs: NOW_MS }, recipientSigner, recipientPq);
  if (!signedStatus.ok) fail(signedStatus, `${disputeId} signKemKeyStatus`);
  const status = await checkKemKeyStatus(senderHistory, signedStatus.status, { statement, now: NOW_MS });
  if (!status.ok) fail(status, `${disputeId} checkKemKeyStatus`);

  const sealInput = {
    record: { ...recordFacts, retentionUntilMs: UNTIL_MS },
    disputeId,
    openingHash,
    recipientRetentionUntilMs: UNTIL_MS,
    receipts: [{
      receiptHash: item.hash,
      issued: item.issued.issued,
      pqCoseHex: item.issued.pqCoseHex,
      disclosures: item.disclosures,
    }],
    receiptPolicy: policy,
    holder: holderSigner,
    kemStatement,
    kemPins: [recipientPin],
    status: status.status,
    signer: issuerSigner,
    pqSigner: issuerPq,
    clock: () => NOW_MS,
  };
  if (holderPqSigner !== undefined) sealInput.holderPq = holderPqSigner;
  const sealedResult = await sealDisclosure(senderHistory, sealInput);
  if (!sealedResult.ok) fail(sealedResult, `${disputeId} sealDisclosure`);
  if (sealedResult.sealed.length !== 1) throw new Error(`${disputeId} sealed ${sealedResult.sealed.length} objects`);
  const sealed = structuredClone(sealedResult.sealed[0]);
  return { opening, disclosure: record, recordFacts, pairPems, kemStatement, kemStatementHash, sealed };
}

function openFacts(group) {
  return {
    record: group.recordFacts,
    recordPolicy: policy,
    receiptPolicy: policy,
    kemStatementHash: group.kemStatementHash,
    recipientPrivateKey: kemPrivateKey,
    sealed: [group.sealed],
  };
}

async function plaintextOf(object, group) {
  const kept = { payload: null };
  const envelope = cose.verifyHybridEnvelopeWithPair(object, policy, "receipt", CTY_SEALED_DISCLOSURE, (payload) => {
    kept.payload = new Uint8Array(payload);
    return null;
  });
  if (!envelope.ok) fail(envelope, "envelope");
  const opened = await openEncrypt0(kept.payload, {
    recipientPrivateKey: kemPrivateKey,
    kid: group.recordFacts.recipient,
    kemStatementHash: fromHex(group.kemStatementHash),
    receiptHash: fromHex(group.recordFacts.receiptHashes[0]),
    externalAad: fromHex(group.recordFacts.disclosureRecordHash),
  });
  if (!opened.ok) fail(opened, "openEncrypt0");
  return opened.plaintext;
}

async function reseal(plaintext, group) {
  if (plaintext.length > SEALED_PLAINTEXT_MAX) {
    throw new Error(`plaintext is ${plaintext.length} octets; the bound is ${SEALED_PLAINTEXT_MAX}`);
  }
  const out = await sealEncrypt0({
    plaintext,
    recipientPublicKey: kemPublicKey,
    kid: group.recordFacts.recipient,
    kemStatementHash: fromHex(group.kemStatementHash),
    receiptHash: fromHex(group.recordFacts.receiptHashes[0]),
    externalAad: fromHex(group.recordFacts.disclosureRecordHash),
  });
  if (!out.ok) fail(out, "sealEncrypt0");
  const classic = signCoseSign1(out.encrypt0, issuerSigner, CTY_SEALED_DISCLOSURE);
  const pq = signPqCoseSign1(classic, issuerPq, CTY_SEALED_DISCLOSURE);
  return { hybrid: 1, receipt: { coseHex: toHex(classic) }, pqCoseHex: toHex(pq) };
}

async function expectOpen(group, object, id) {
  const result = await openSealedDisclosure({ ...openFacts(group), sealed: [object] });
  if (!result.ok) fail(result, id);
  if (result.receipts.length !== 1) throw new Error(`${id} opened ${result.receipts.length} receipts`);
  const receipt = result.receipts[0];
  if (receipt.receiptHash !== group.recordFacts.receiptHashes[0]) {
    throw new Error(`${id} opened ${receipt.receiptHash}, not the listed receipt`);
  }
  return {
    verdict: "opened",
    receipts: [{ receiptHash: receipt.receiptHash, claims: claimList(receipt.claims) }],
    plaintexts: [toHex(await plaintextOf(object, group))],
  };
}

async function expectRefuse(group, object, id, code) {
  const result = await openSealedDisclosure({ ...openFacts(group), sealed: [object] });
  if (result.ok) throw new Error(`${id} opened`);
  if (code !== undefined && result.code !== code) {
    throw new Error(`${id}: ${result.code}: ${result.detail}, expected ${code}`);
  }
  if (!result.detail.startsWith("sealed[0]: ")) throw new Error(`${id}: refused at ${result.detail}`);
  return { code: result.code, expected: { verdict: "refused", code: result.code } };
}

function withHolder(presentation, pqHalf, holderHalf) {
  const value = { presentation, pqHalf };
  Object.defineProperty(value, "holderPqHalf", { value: holderHalf, enumerable: true, writable: true, configurable: true });
  return value;
}

// The issuer half stored in the compact triple, with its null payload replaced
// by a one-octet byte string. The pad is the one sealedPadLength computes from
// those stored lengths.
function issuerPayloadPlaintext(compactPlaintext) {
  const map = decodeCbor(compactPlaintext);
  const parts = mapGet(map, LABEL_PRESENTATION);
  if (!Array.isArray(parts) || parts.length !== 3) throw new Error("the compact plaintext is not a triple");
  const [presentation, detached, holder] = parts;
  const coseParts = decodeCbor(detached);
  if (!Array.isArray(coseParts) || coseParts.length !== 4 || coseParts[2] !== null) {
    throw new Error("the issuer half is not a detached COSE_Sign1 with a null payload");
  }
  const payload = new Uint8Array([0]);
  const rewritten = new Uint8Array(encodeCbor([coseParts[0], cborMap([]), payload, coseParts[3]]));
  const unpadded = unpaddedLength(presentation.length, rewritten.length, holder.length);
  const pad = sealedPadLength(unpadded);
  const encoded = new Uint8Array(encodeCbor(cborMap([
    [LABEL_PRESENTATION, [presentation, rewritten, holder]],
    [LABEL_PAD, new Uint8Array(pad)],
  ])));
  if (encoded.length !== unpadded + headLength(pad) + pad) throw new Error("the issuer-payload plaintext pad does not match its length");
  if (encoded.length % 1024 !== 0 || encoded.length > SEALED_PLAINTEXT_MAX) {
    throw new Error(`the issuer-payload plaintext is ${encoded.length} octets`);
  }
  return encoded;
}

const holderGroup = await sealGroup("dispute-sealed-v2-holder", listedHolder, ["amount"], holderPq);
const holderPlain = await plaintextOf(holderGroup.sealed, holderGroup);
const holderDecoded = decodeSealedPlaintext(holderPlain);
if (!holderDecoded.ok || holderDecoded.holderPqHalf === undefined) fail(holderDecoded, "compact plaintext");
if (!presentationNamesHolderPq(holderDecoded.presentation)) {
  throw new Error("the holder presentation does not name claim -71101");
}
if (holderPlain.length % 1024 !== 0 || holderPlain.length > SEALED_PLAINTEXT_MAX) {
  throw new Error(`the compact plaintext is ${holderPlain.length} octets`);
}

const compactExpected = await expectOpen(holderGroup, holderGroup.sealed, "compact");
if (compactExpected.plaintexts[0] !== toHex(holderPlain)) throw new Error("compact plaintext differs from the seal");

const twoEncoded = encodeSealedPlaintext({ presentation: holderDecoded.presentation, pqHalf: holderDecoded.pqHalf });
if (!twoEncoded.ok) fail(twoEncoded, "two-element plaintext");
const twoDecoded = decodeSealedPlaintext(twoEncoded.plaintext);
if (!twoDecoded.ok || twoDecoded.holderPqHalf !== undefined) throw new Error("the two-element plaintext still carries a holder half");
const twoSealed = await reseal(twoEncoded.plaintext, holderGroup);
const twoRefused = await expectRefuse(holderGroup, twoSealed, "two-element", "pq-signature-missing");

const flippedHolder = new Uint8Array(holderDecoded.holderPqHalf);
flippedHolder[flippedHolder.length - 1] ^= 0x01;
const changedEncoded = encodeSealedPlaintext(withHolder(holderDecoded.presentation, holderDecoded.pqHalf, flippedHolder));
if (!changedEncoded.ok) fail(changedEncoded, "changed holder plaintext");
const changedSealed = await reseal(changedEncoded.plaintext, holderGroup);
const changedRefused = await expectRefuse(holderGroup, changedSealed, "holder-changed", "pq-signature-bad");

const foreignEncoded = encodeSealedPlaintext(withHolder(holderDecoded.presentation, holderDecoded.pqHalf, foreignHolderHalf));
if (!foreignEncoded.ok) fail(foreignEncoded, "foreign holder plaintext");
const foreignSealed = await reseal(foreignEncoded.plaintext, holderGroup);
const foreignRefused = await expectRefuse(holderGroup, foreignSealed, "holder-foreign");

const issuerPlain = issuerPayloadPlaintext(holderPlain);
const issuerDecoded = decodeSealedPlaintext(issuerPlain);
if (issuerDecoded.ok) throw new Error("the issuer-payload plaintext decoded");
if (issuerDecoded.code !== "disclosure-encoding") fail(issuerDecoded, "issuer-payload decode");
const issuerSealed = await reseal(issuerPlain, holderGroup);
const issuerRefused = await expectRefuse(holderGroup, issuerSealed, "issuer-payload", "disclosure-encoding");

const classicGroup = await sealGroup("dispute-sealed-v2-classic", classicReceipt, ["amount", "currency"]);
const classicPlain = await plaintextOf(classicGroup.sealed, classicGroup);
const classicDecoded = decodeSealedPlaintext(classicPlain);
if (!classicDecoded.ok || classicDecoded.holderPqHalf !== undefined) fail(classicDecoded, "classic plaintext");
if (presentationNamesHolderPq(classicDecoded.presentation)) {
  throw new Error("the classic presentation names claim -71101");
}
const classicExpected = await expectOpen(classicGroup, classicGroup.sealed, "classic");

function groupRecord(group, id, note, cases) {
  return {
    id,
    note,
    opening: group.opening,
    disclosure: group.disclosure,
    heldReceiptHashes: [...group.recordFacts.receiptHashes],
    kemStatement: group.kemStatement,
    kemStatementHash: group.kemStatementHash,
    record: {
      recipient: group.recordFacts.recipient,
      disclosureRecordHash: group.recordFacts.disclosureRecordHash,
      receiptHashes: group.recordFacts.receiptHashes,
      claims: group.recordFacts.claims,
      pair: group.pairPems,
    },
    cases,
  };
}

const file = {
  format: "cedulon-verifier-vectors/sealed/2",
  reference: {
    packages: published,
    signatures: SIGNATURES_NOTE,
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
  policy: POLICY_CONFIG,
  keys: {
    issuer: { ed25519Spki: ISSUER.publicPem, mlDsa87Spki: ISSUER_PQ.publicPem },
    recipient: { ed25519Spki: RECIPIENT.publicPem, mlDsa87Spki: RECIPIENT_PQ.publicPem },
    holder: { ed25519Spki: HOLDER.publicPem, mlDsa87Spki: HOLDER_PQ.publicPem },
    foreignHolder: { ed25519Spki: FOREIGN_HOLDER.publicPem, mlDsa87Spki: FOREIGN_PQ.publicPem },
    seeds: "Ed25519 RFC 8032 section 7.1 test 1 (issuer), test 2 (holder) and test 3 (recipient); the foreign holder's Ed25519 seed is 0x05 repeated; ML-DSA-87 seed 0x01 repeated (issuer), 0x02 repeated (recipient), 0x03 repeated (holder) and 0x04 repeated (foreign holder)",
  },
  recipient: {
    seedLabel: RECIPIENT_SEED_LABEL,
    derivation: "ikm is the SHA-256 of the UTF-8 seed label; (privateKey, publicKey) = DeriveKeyPair(ikm) of MLKEM1024-P384, serialized. This differs from Cedulon's interop/pq/v2, which uses the SHA-256 of the UTF-8 label directly as the private seed; each data set opens only with its own derivation, so an implementation must follow this one",
    ikm: toHex(recipientIkm),
    privateKey: toHex(kemPrivateKey),
    publicKey: toHex(kemPublicKey),
  },
  groups: [
    groupRecord(holderGroup, "holder", "one receipt whose issued payload names claim -71101; five seals of that receipt", [
      {
        id: "compact",
        note: "the compact triple [presentation, detached issuer half, holder half]; the issuer half's payload is the CBOR simple null and the pad is computed from the stored lengths",
        sealed: [holderGroup.sealed],
        expected: compactExpected,
      },
      {
        id: "two-element",
        note: "the same receipt as the two-element plaintext; the issued payload names claim -71101",
        sealed: [twoSealed],
        expected: twoRefused.expected,
      },
      {
        id: "holder-changed",
        note: "the holder half's last octet flipped",
        sealed: [changedSealed],
        expected: changedRefused.expected,
      },
      {
        id: "holder-foreign",
        note: "the holder half taken from another receipt, which this record does not list",
        sealed: [foreignSealed],
        expected: foreignRefused.expected,
      },
      {
        id: "issuer-payload",
        note: "the issuer half's payload is a one-octet byte string, not the CBOR simple null; the plaintext stays within 14336 octets",
        sealed: [issuerSealed],
        expected: issuerRefused.expected,
      },
    ]),
    groupRecord(classicGroup, "classic", "one receipt that names no claim -71101", [
      {
        id: "classic",
        note: "the two-element plaintext of a receipt that names no claim -71101; it opens",
        sealed: [classicGroup.sealed],
        expected: classicExpected,
      },
    ]),
  ],
};

writeFileSync(new URL("./sealed-v2.json", import.meta.url), JSON.stringify(file, null, 2) + "\n");
for (const group of file.groups) {
  for (const row of group.cases) {
    const shown = row.expected.verdict === "opened" ? { verdict: "opened" } : row.expected;
    console.log(`${group.id} ${row.id} ${JSON.stringify(shown)}`);
  }
}
console.log(`${file.groups.reduce((n, group) => n + group.cases.length, 0)} cases`);
