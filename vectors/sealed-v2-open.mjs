// Opens every case of a sealed-v2.json file with the published 0.25.0 packages
// installed under vectors/sealed-0250. Each group is one disclosure record.
// An opened case must present that group's listed receipt, the claims the file
// records, and the plaintext octets the file records. A refused case must
// return the file's code. The recipient key is derived from the seed label,
// as the file's derivation states, not read from the file.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ENTRIES = {
  "@cedulon/cose": ["0.25.0", "dist/index.js"],
  "@cedulon/disclosure-hpke": ["0.25.0", "dist/index.js"],
  "@cedulon/receipts": ["0.25.0", "dist/index.js"],
  hpke: ["1.1.10", "index.js"],
};

/**
 * The four modules of a sealed-0250 install, after checking that each is the
 * pinned version. Throws when the install is missing or another version.
 */
export async function loadSealed0250(install = path.join(HERE, "sealed-0250")) {
  const loaded = {};
  for (const [name, [version, entry]] of Object.entries(ENTRIES)) {
    const pkgDir = path.join(install, "node_modules", ...name.split("/"));
    const manifestPath = path.join(pkgDir, "package.json");
    if (!existsSync(manifestPath)) throw new Error(`${name} is not installed under vectors/sealed-0250; run npm ci there`);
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

function claimsOf(claims) {
  return claims.map((claim) => ({ name: claim.name, key: claim.key, value: claim.value, disclosed: claim.disclosed }));
}

/**
 * Every way `file` differs from opening each of its cases with the reference,
 * as messages; an empty list when every case matches.
 */
export async function sealedV2Problems(file, modules) {
  const { cose, disclosure, receipts, hpke } = modules;
  const problems = [];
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
  const pins = {
    issuerRootPem: [file.keys.issuer.ed25519Spki],
    payeeRootPem: [],
    arbiterPem: [],
  };

  for (const group of file.groups) {
    const at = group.id;
    const statementHash = createHash("sha256").update(fromHex(group.kemStatement.receipt.coseHex)).digest("hex");
    if (statementHash !== group.kemStatementHash) problems.push(`${at} kemStatementHash is not the SHA-256 of the statement`);
    const verified = receipts.verifyDisclosureRecordWithPair(
      group.disclosure,
      group.opening,
      policy,
      pins,
      group.heldReceiptHashes,
    );
    if (!verified.ok) {
      problems.push(`${at} disclosure: ${verified.code}`);
      continue;
    }
    const facts = {
      recipient: verified.claims.recipient,
      disclosureRecordHash: verified.disclosureHash,
      receiptHashes: [...verified.claims.receiptHashes],
      claims: verified.claims.claims.map((row) => ({ receiptHash: row.receiptHash, claims: [...row.claims] })),
      pair: verified.pair,
    };
    if (facts.recipient !== group.record.recipient) problems.push(`${at} recipient differs from the verified record`);
    if (facts.disclosureRecordHash !== group.record.disclosureRecordHash) problems.push(`${at} disclosureRecordHash differs`);
    if (!isDeepStrictEqual(facts.receiptHashes, group.record.receiptHashes)) problems.push(`${at} receiptHashes differ`);
    if (!isDeepStrictEqual(facts.receiptHashes, group.heldReceiptHashes)) problems.push(`${at} heldReceiptHashes differ`);
    if (!isDeepStrictEqual(facts.claims, group.record.claims)) problems.push(`${at} claim rows differ`);
    const edPem = verified.pair.edKey.export({ type: "spki", format: "pem" }).toString();
    const pqPem = verified.pair.pqKey.export({ type: "spki", format: "pem" }).toString();
    if (edPem !== group.record.pair.ed25519Spki || pqPem !== group.record.pair.mlDsa87Spki) {
      problems.push(`${at} pair differs from the verified record`);
    }

    for (const row of group.cases) {
      const result = await disclosure.openSealedDisclosure({
        record: facts,
        recordPolicy: policy,
        receiptPolicy: policy,
        kemStatementHash: group.kemStatementHash,
        recipientPrivateKey: privateKey,
        sealed: row.sealed,
      });
      if (row.expected.verdict === "opened") {
        if (!result.ok) {
          problems.push(`${row.id}: ${result.code}`);
          continue;
        }
        if (result.receipts.length !== 1 || result.receipts[0].receiptHash !== facts.receiptHashes[0]) {
          problems.push(`${row.id} does not open the listed receipt`);
          continue;
        }
        const claims = claimsOf(result.receipts[0].claims);
        if (!isDeepStrictEqual(claims, row.expected.receipts[0].claims)) {
          problems.push(`${row.id} opens other claims than expected.receipts[0].claims`);
        }
        if (result.receipts[0].receiptHash !== row.expected.receipts[0].receiptHash) {
          problems.push(`${row.id} receipt hash differs from expected.receipts[0].receiptHash`);
        }
        const opened = await disclosure.openEncrypt0(await envelopePayload(cose, disclosure, row.sealed[0], policy), {
          recipientPrivateKey: privateKey,
          kid: facts.recipient,
          kemStatementHash: fromHex(group.kemStatementHash),
          receiptHash: fromHex(facts.receiptHashes[0]),
          externalAad: fromHex(facts.disclosureRecordHash),
        });
        if (!opened.ok) {
          problems.push(`${row.id} plaintext: ${opened.code}`);
        } else if (toHex(opened.plaintext) !== row.expected.plaintexts[0]) {
          problems.push(`${row.id} opens to other octets than expected.plaintexts[0]`);
        }
      } else if (result.ok) {
        problems.push(`${row.id} opened`);
      } else if (result.code !== row.expected.code) {
        problems.push(`${row.id}: ${result.code}, expected ${row.expected.code}`);
      }
    }
  }
  return problems;
}

async function envelopePayload(cose, disclosure, object, policy) {
  let payload = null;
  const envelope = cose.verifyHybridEnvelopeWithPair(object, policy, "receipt", disclosure.CTY_SEALED_DISCLOSURE, (bytes) => {
    payload = new Uint8Array(bytes);
    return null;
  });
  if (!envelope.ok) throw new Error(`envelope: ${envelope.code}`);
  return payload;
}
