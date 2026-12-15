// Outside CI. `npm test` runs check-vectors.test.mjs only. This file copies
// the generator, the A.6 copy and the sealed-0230 install into two temporary
// directories, regenerates sealed-v1.json in each, and compares both with the
// committed file. HPKE encapsulation, SD-CWT salts, the key binding token cti
// and ML-DSA-87 signing are randomized, so ek, ciphertext, signature,
// receipt hash and plaintext bytes are not compared across files; the A.6
// block is. Instead each fresh file is opened on its own with the sealed-0230
// packages, and every positive object must give that file's own plaintext,
// receipt hash and claims, as check-vectors.test.mjs requires of the
// committed file.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadSealed0230, sealedPositiveProblems } from "./sealed-open.mjs";

const dir = path.dirname(fileURLToPath(import.meta.url));

// What regeneration keeps: the case identities, verdicts and codes; that
// each opened receipt sits at its own place in the record's receiptHashes;
// its claims; the number and length of the plaintexts; the keys and the
// recipient's KEM key pair. @cedulon/receipts keeps receiptHashes sorted and
// the hashes follow the salts, so which receipt comes first is not kept: rows
// and receipts are compared as sets of claims. The opening lists the receipt
// hashes, so the KEM key statement, which names the opening, is not kept.
// Plaintext lengths are a projection only; sealedPositiveProblems checks the
// octets of each file against its own openings.
function byClaims(items) {
  return items
    .map((item) => ({ key: JSON.stringify(item), item }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
    .map(({ item }) => item);
}

export function project(file) {
  const order = file.record.receiptHashes;
  const placed = (items) => byClaims(items.map((item, i) => ({ inOrder: item.receiptHash === order[i], claims: item.claims })));
  return {
    format: file.format,
    reference: file.reference,
    suite: file.suite,
    policy: file.policy,
    keys: file.keys,
    recipient: {
      seedLabel: file.recipient.seedLabel,
      derivation: file.recipient.derivation,
      ikm: file.recipient.ikm,
      privateKey: file.recipient.privateKey,
      publicKey: file.recipient.publicKey,
    },
    record: {
      recipient: file.record.recipient,
      receiptCount: order.length,
      rows: placed(file.record.claims),
      pair: file.record.pair,
    },
    cases: file.cases.map((row) => ({
      id: row.id,
      note: row.note,
      sealedCount: row.sealed.length,
      verdict: row.expected.verdict,
      code: row.expected.code,
      receipts: row.expected.receipts === undefined ? undefined : placed(row.expected.receipts),
      plaintextLengths: row.expected.plaintexts?.map((hex) => hex.length / 2).sort((a, b) => a - b),
    })),
  };
}

function regenerate() {
  const tmp = mkdtempSync(path.join(tmpdir(), "cedulon-sealed-"));
  try {
    cpSync(path.join(dir, "generate-sealed.mjs"), path.join(tmp, "generate-sealed.mjs"));
    cpSync(path.join(dir, "hpke-pq-05-a6.txt"), path.join(tmp, "hpke-pq-05-a6.txt"));
    cpSync(path.join(dir, "sealed-0230"), path.join(tmp, "sealed-0230"), { recursive: true });
    const run = spawnSync(process.execPath, ["generate-sealed.mjs"], { cwd: tmp, encoding: "utf8" });
    assert.equal(run.status, 0, `${run.stderr}\n${run.stdout}`);
    return JSON.parse(readFileSync(path.join(tmp, "sealed-v1.json"), "utf8"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

test("the projection keeps claims, places and codes and drops the randomized bytes", () => {
  const file = {
    format: "f",
    reference: {},
    suite: {},
    policy: {},
    keys: {},
    recipient: {
      seedLabel: "s", derivation: "d", ikm: "00", privateKey: "01", publicKey: "02",
      kemStatement: { hybrid: 1, receipt: { coseHex: "03" }, pqCoseHex: "04" }, kemStatementHash: "05",
    },
    record: {
      recipient: "r",
      receiptHashes: ["aa", "bb"],
      claims: [{ receiptHash: "aa", claims: ["amount"] }, { receiptHash: "bb", claims: ["amount", "currency"] }],
      pair: {},
    },
    cases: [{
      id: "positive", note: "n", sealed: [{}, {}],
      expected: {
        verdict: "opened",
        receipts: [
          { receiptHash: "aa", claims: [{ name: "amount", value: "1" }] },
          { receiptHash: "bb", claims: [{ name: "currency", value: "EUR" }] },
        ],
        plaintexts: ["0011", "001122"],
      },
    }],
  };
  // New salts: other hashes, and the receipts sorted the other way round.
  const resalted = structuredClone(file);
  resalted.record.receiptHashes = ["cc", "dd"];
  resalted.record.claims = [{ receiptHash: "cc", claims: ["amount", "currency"] }, { receiptHash: "dd", claims: ["amount"] }];
  resalted.recipient.kemStatement.pqCoseHex = "06";
  resalted.cases[0].expected.receipts = [
    { receiptHash: "cc", claims: [{ name: "currency", value: "EUR" }] },
    { receiptHash: "dd", claims: [{ name: "amount", value: "1" }] },
  ];
  resalted.cases[0].expected.plaintexts = ["334455", "6677"];
  assert.deepEqual(project(resalted), project(file));
  const otherValue = structuredClone(file);
  otherValue.cases[0].expected.receipts[0].claims[0].value = "2";
  assert.notDeepEqual(project(otherValue), project(file));
  const outOfPlace = structuredClone(file);
  outOfPlace.cases[0].expected.receipts[0].receiptHash = "bb";
  assert.notDeepEqual(project(outOfPlace), project(file));
  const longer = structuredClone(file);
  longer.cases[0].expected.plaintexts = ["0011", "00112233"];
  assert.notDeepEqual(project(longer), project(file));
  const otherCode = structuredClone(file);
  otherCode.cases[0].id = "neg-kid";
  assert.notDeepEqual(project(otherCode), project(file));
});

// Both regenerations, made once for the tests below.
let regenerated;
function twoRegenerations() {
  regenerated ??= [regenerate(), regenerate()];
  return regenerated;
}

test("two temporary regenerations keep the sealed cases and the A.6 copy", { timeout: 300_000 }, async () => {
  const committed = JSON.parse(readFileSync(path.join(dir, "sealed-v1.json"), "utf8"));
  const modules = await loadSealed0230();
  const [first, second] = twoRegenerations();
  assert.deepEqual(project(first), project(committed));
  assert.deepEqual(project(second), project(committed));
  for (const fresh of [first, second]) {
    assert.equal(JSON.stringify(fresh.kat, null, 2), JSON.stringify(committed.kat, null, 2));
    assert.deepEqual(await sealedPositiveProblems(fresh, modules), []);
  }
});

test("a regenerated file with its plaintexts swapped or one octet changed fails the open check", { timeout: 300_000 }, async () => {
  const modules = await loadSealed0230();
  const [fresh] = twoRegenerations();
  const swapped = structuredClone(fresh);
  swapped.cases[0].expected.plaintexts.reverse();
  assert.deepEqual(project(swapped), project(fresh), "the projection alone does not see the swap");
  assert.deepEqual(await sealedPositiveProblems(swapped, modules), [
    "sealed[0] opens to other octets than expected.plaintexts[0]",
    "sealed[1] opens to other octets than expected.plaintexts[1]",
  ]);
  const changed = structuredClone(fresh);
  const hex = changed.cases[0].expected.plaintexts[0];
  const last = hex.length - 2;
  changed.cases[0].expected.plaintexts[0] = hex.slice(0, last) + (parseInt(hex.slice(last), 16) ^ 0x80).toString(16).padStart(2, "0");
  assert.deepEqual(project(changed), project(fresh), "the projection alone does not see the octet");
  assert.deepEqual(await sealedPositiveProblems(changed, modules), ["sealed[0] opens to other octets than expected.plaintexts[0]"]);
});
