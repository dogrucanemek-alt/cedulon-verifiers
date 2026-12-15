// Outside CI. `npm test` runs check-vectors.test.mjs only. This file copies
// the generator and the dispute-0230 install, regenerates dispute-v1.json, and
// compares expected results. ML-DSA-87 signing is hedged, so signature bytes
// are not compared.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));

// findings and warnings are multisets: order does not matter, repeats do.
function projectReport(report) {
  if (report === undefined) return undefined;
  const out = {};
  for (const key of ["ok", "code", "guarantee", "refused"]) {
    if (Object.hasOwn(report, key)) out[key] = report[key];
  }
  if (Object.hasOwn(report, "findings")) out.findings = [...report.findings].sort();
  if (Object.hasOwn(report, "warnings")) out.warnings = [...report.warnings].sort();
  return out;
}

function project(file) {
  return {
    format: file.format,
    reference: file.reference,
    cases: file.cases.map((row) => ({
      id: row.id,
      kind: row.kind,
      expected: projectReport(row.expected),
      chain: row.chain === undefined ? undefined : projectReport(row.chain.report),
    })),
  };
}

test("findings and warnings compare as multisets", () => {
  const left = { ok: false, findings: ["a", "b", "a"], warnings: ["d", "c"] };
  const right = { ok: false, findings: ["b", "a", "a"], warnings: ["c", "d"] };
  const shorter = { ok: false, findings: ["a", "b"], warnings: ["c", "d"] };
  assert.deepEqual(projectReport(left), projectReport(right));
  assert.notDeepEqual(projectReport(left), projectReport(shorter));
});

test("a temporary regeneration keeps the dispute expected results", { timeout: 180_000 }, () => {
  const tmp = mkdtempSync(path.join(tmpdir(), "cedulon-dispute-"));
  try {
    cpSync(path.join(dir, "generate-dispute.mjs"), path.join(tmp, "generate-dispute.mjs"));
    cpSync(path.join(dir, "dispute-0230"), path.join(tmp, "dispute-0230"), { recursive: true });
    const run = spawnSync(process.execPath, ["generate-dispute.mjs"], { cwd: tmp, encoding: "utf8" });
    assert.equal(run.status, 0, `${run.stderr}\n${run.stdout}`);
    const fresh = JSON.parse(readFileSync(path.join(tmp, "dispute-v1.json"), "utf8"));
    const committed = JSON.parse(readFileSync(path.join(dir, "dispute-v1.json"), "utf8"));
    assert.deepEqual(project(fresh), project(committed));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
