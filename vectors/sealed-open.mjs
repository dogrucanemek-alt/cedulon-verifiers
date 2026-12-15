// Opens every sealed object of a sealed-v1.json positive case on its own with
// the published 0.23.0 packages installed under vectors/sealed-0230, and lists
// where the result differs from what the file records for that object: the
// opened octets against expected.plaintexts[i], the digest of the verified
// presentation against record.receiptHashes[i], and the opened claims against
// expected.receipts[i].claims. Regeneration randomizes these bytes, so each
// file is checked against its own openings, never against another file.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ENTRIES = {
  "@cedulon/cose": ["0.23.0", "dist/index.js"],
  "@cedulon/disclosure-hpke": ["0.23.0", "dist/index.js"],
  "@cedulon/receipts": ["0.23.0", "dist/index.js"],
  hpke: ["1.1.10", "index.js"],
};

/**
 * The four modules of a sealed-0230 install, after checking that each is the
 * pinned version. Throws when the install is missing or another version.
 */
export async function loadSealed0230(install = path.join(HERE, "sealed-0230")) {
  const loaded = {};
  for (const [name, [version, entry]] of Object.entries(ENTRIES)) {
    const pkgDir = path.join(install, "node_modules", ...name.split("/"));
    const manifestPath = path.join(pkgDir, "package.json");
    if (!existsSync(manifestPath)) throw new Error(`${name} is not installed under vectors/sealed-0230; run npm ci there`);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    if (manifest.version !== version) throw new Error(`${name} installed version is ${manifest.version}, not ${version}`);
    loaded[name] = await import(pathToFileURL(path.join(pkgDir, entry)).href);
  }
  return {
    cose: loaded["@cedulon/cose"],
    disclosure: loaded["@cedulon/disclosure-hpke"],
    receipts: loaded["@cedulon/receipts"],
    hpke: loaded.hpke,
  };
}

function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function fromHex(hex) {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function samePem(key, pem) {
  return key.export({ type: "spki", format: "pem" }).toString() === pem;
}

/**
 * Every way the positive case of `file` differs from its own openings, as
 * messages; an empty list when each sealed object i opens to
 * expected.plaintexts[i], presents record.receiptHashes[i] and opens
 * expected.receipts[i].claims. The recipient key is derived from the seed
 * label as the file's derivation states, not read from the file.
 */
export async function sealedPositiveProblems(file, modules) {
  const { cose, disclosure, receipts, hpke } = modules;
  const problems = [];
  const row = file.cases.find((item) => item.id === "positive");
  if (row === undefined) return ["no positive case"];
  const { plaintexts, receipts: expected } = row.expected;
  const order = file.record.receiptHashes;
  if (row.sealed.length !== order.length || plaintexts.length !== order.length || expected.length !== order.length) {
    return [`${row.sealed.length} sealed objects, ${plaintexts.length} plaintexts, ${expected.length} receipts and ${order.length} receipt hashes`];
  }

  const suite = new hpke.CipherSuite(hpke.KEM_MLKEM1024_P384, hpke.KDF_HKDF_SHA384, hpke.AEAD_AES_256_GCM);
  const ikm = createHash("sha256").update(file.recipient.seedLabel, "utf8").digest();
  const pair = await suite.DeriveKeyPair(new Uint8Array(ikm), true);
  const privateKey = await suite.SerializePrivateKey(pair.privateKey);
  if (toHex(ikm) !== file.recipient.ikm) problems.push("recipient ikm is not the SHA-256 of the seed label");
  if (toHex(privateKey) !== file.recipient.privateKey) problems.push("recipient privateKey is not DeriveKeyPair(ikm)");
  if (toHex(await suite.SerializePublicKey(pair.publicKey)) !== file.recipient.publicKey) {
    problems.push("recipient publicKey is not DeriveKeyPair(ikm)");
  }

  const created = cose.createHybridPolicy(structuredClone(file.policy));
  if (!created.ok) return [...problems, `policy: ${created.code}`];
  const policy = created.policy;
  for (let i = 0; i < row.sealed.length; i += 1) {
    const at = `sealed[${i}]`;
    let payload = null;
    const envelope = cose.verifyHybridEnvelopeWithPair(row.sealed[i], policy, "receipt", disclosure.CTY_SEALED_DISCLOSURE, (bytes) => {
      payload = new Uint8Array(bytes);
      return null;
    });
    if (!envelope.ok) {
      problems.push(`${at} envelope: ${envelope.code}`);
      continue;
    }
    if (!samePem(envelope.pair.edKey, file.record.pair.ed25519Spki) || !samePem(envelope.pair.pqKey, file.record.pair.mlDsa87Spki)) {
      problems.push(`${at} is not signed by the record's pair`);
      continue;
    }
    const opened = await disclosure.openEncrypt0(payload, {
      recipientPrivateKey: privateKey,
      kid: file.record.recipient,
      kemStatementHash: fromHex(file.recipient.kemStatementHash),
      receiptHash: fromHex(order[i]),
      externalAad: fromHex(file.record.disclosureRecordHash),
    });
    if (!opened.ok) {
      problems.push(`${at} does not open: ${opened.code}`);
      continue;
    }
    if (toHex(opened.plaintext) !== plaintexts[i]) problems.push(`${at} opens to other octets than expected.plaintexts[${i}]`);
    const decoded = disclosure.decodeSealedPlaintext(opened.plaintext);
    if (!decoded.ok) {
      problems.push(`${at} plaintext: ${decoded.code}`);
      continue;
    }
    const presented = receipts.verifyHybridBlindedReceiptStructured(
      { hybrid: 1, receipt: { coseHex: toHex(decoded.presentation) }, pqCoseHex: toHex(decoded.pqHalf) },
      policy,
      file.record.recipient,
    );
    if (!presented.ok) {
      problems.push(`${at} presentation: ${presented.code}`);
      continue;
    }
    if (presented.receiptHash !== order[i]) problems.push(`${at} presents ${presented.receiptHash}, not record.receiptHashes[${i}]`);
    const claims = presented.claims.map((claim) => ({ name: claim.name, key: claim.key, value: claim.value, disclosed: claim.disclosed }));
    if (!isDeepStrictEqual(claims, expected[i].claims)) problems.push(`${at} opens other claims than expected.receipts[${i}].claims`);
  }
  return problems;
}
