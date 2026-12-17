// Outside CI. `npm test` runs check-vectors.test.mjs only. This file copies
// the generator and the sealed-0250 install into two temporary directories,
// regenerates sealed-v2.json in each, and compares both with the committed
// file. HPKE encapsulation, SD-CWT salts, the key binding token cti and
// ML-DSA-87 signing are randomized, so those bytes are not compared. Instead
// each fresh file is opened on its own with the sealed-0250 packages, and
// every case must give that file's own verdict, code, claims and plaintext.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadSealed0250, sealedV2Problems } from "./sealed-v2-open.mjs";

const dir = path.dirname(fileURLToPath(import.meta.url));

// What regeneration keeps: the case identities, verdicts and codes; that
// each opened receipt sits at its group's listed receipt; its claims; and
// the plaintext lengths. Receipt hashes follow the salts, so the hashes
// themselves are not kept.
function project(file) {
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
    groups: file.groups.map((group) => {
      const order = group.record.receiptHashes;
      const placed = (items) => items.map((item, i) => ({ inOrder: item.receiptHash === order[i], claims: item.claims }));
      return {
        id: group.id,
        note: group.note,
        recipient: group.record.recipient,
        receiptCount: order.length,
        heldMatches: JSON.stringify(group.heldReceiptHashes) === JSON.stringify(order),
        rows: group.record.claims.map((row, i) => ({ inOrder: row.receiptHash === order[i], claims: row.claims })),
        pair: group.record.pair,
        cases: group.cases.map((row) => ({
          id: row.id,
          note: row.note,
          sealedCount: row.sealed.length,
          verdict: row.expected.verdict,
          code: row.expected.code,
          receipts: row.expected.receipts === undefined ? undefined : placed(row.expected.receipts),
          plaintextLengths: row.expected.plaintexts?.map((hex) => hex.length / 2),
        })),
      };
    }),
  };
}

function regenerate() {
  const tmp = mkdtempSync(path.join(tmpdir(), "cedulon-sealed-v2-"));
  try {
    cpSync(path.join(dir, "generate-sealed-v2.mjs"), path.join(tmp, "generate-sealed-v2.mjs"));
    cpSync(path.join(dir, "sealed-0250"), path.join(tmp, "sealed-0250"), { recursive: true });
    const run = spawnSync(process.execPath, ["generate-sealed-v2.mjs"], { cwd: tmp, encoding: "utf8" });
    assert.equal(run.status, 0, `${run.stderr}\n${run.stdout}`);
    return JSON.parse(readFileSync(path.join(tmp, "sealed-v2.json"), "utf8"));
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
    recipient: { seedLabel: "s", derivation: "d", ikm: "00", privateKey: "01", publicKey: "02" },
    groups: [{
      id: "holder",
      note: "n",
      heldReceiptHashes: ["aa"],
      record: {
        recipient: "r",
        receiptHashes: ["aa"],
        claims: [{ receiptHash: "aa", claims: ["amount"] }],
        pair: {},
      },
      cases: [{
        id: "compact",
        note: "c",
        sealed: [{}],
        expected: {
          verdict: "opened",
          receipts: [{ receiptHash: "aa", claims: [{ name: "amount", value: "1250" }] }],
          plaintexts: ["0011"],
        },
      }],
    }],
  };
  const resalted = structuredClone(file);
  resalted.groups[0].heldReceiptHashes = ["cc"];
  resalted.groups[0].record.receiptHashes = ["cc"];
  resalted.groups[0].record.claims[0].receiptHash = "cc";
  resalted.groups[0].cases[0].expected.receipts[0].receiptHash = "cc";
  resalted.groups[0].cases[0].expected.plaintexts = ["3344"];
  assert.deepEqual(project(resalted), project(file));
  const otherValue = structuredClone(file);
  otherValue.groups[0].cases[0].expected.receipts[0].claims[0].value = "2";
  assert.notDeepEqual(project(otherValue), project(file));
  const otherCode = structuredClone(file);
  otherCode.groups[0].cases[0].expected.code = "pq-signature-bad";
  assert.notDeepEqual(project(otherCode), project(file));
});

let regenerated;
function twoRegenerations() {
  regenerated ??= [regenerate(), regenerate()];
  return regenerated;
}

test("two temporary regenerations keep the sealed-v2 cases", { timeout: 300_000 }, async () => {
  const committed = JSON.parse(readFileSync(path.join(dir, "sealed-v2.json"), "utf8"));
  const modules = await loadSealed0250();
  const [first, second] = twoRegenerations();
  assert.deepEqual(project(first), project(committed));
  assert.deepEqual(project(second), project(committed));
  for (const fresh of [first, second]) {
    assert.deepEqual(await sealedV2Problems(fresh, modules), []);
  }
});

test("a regenerated plaintext with one octet changed fails the open check", { timeout: 300_000 }, async () => {
  const modules = await loadSealed0250();
  const [fresh] = twoRegenerations();
  const changed = structuredClone(fresh);
  const row = changed.groups[0].cases[0];
  const hex = row.expected.plaintexts[0];
  const last = hex.length - 2;
  row.expected.plaintexts[0] = hex.slice(0, last) + (parseInt(hex.slice(last), 16) ^ 0x80).toString(16).padStart(2, "0");
  assert.deepEqual(project(changed), project(fresh), "the projection alone does not see the octet");
  assert.deepEqual(await sealedV2Problems(changed, modules), ["compact opens to other octets than expected.plaintexts[0]"]);
});
