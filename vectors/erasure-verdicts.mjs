// The recorded id and verdict of each erasure case, and the code of each
// refusal. Regeneration may
// change hedged signature bytes. It may not change these.
import { readFileSync } from "node:fs";
import path from "node:path";

export function loadVerdicts(dir) {
  const file = JSON.parse(readFileSync(path.join(dir, "erasure-verdicts.json"), "utf8"));
  if (!Array.isArray(file.cases)) throw new Error("erasure-verdicts.json has no cases");
  return file.cases;
}

function snapshot(row) {
  if (row.reference) {
    const ok = row.reference.ok === true;
    return ok ? { id: row.id, ok } : { id: row.id, ok, code: row.reference.code };
  }
  const ok = row.ok === true;
  return ok ? { id: row.id, ok } : { id: row.id, ok, code: row.code };
}

function label(row) {
  return row.ok ? "ok" : String(row.code);
}

/** Differences by id. Empty means the generated cases match the recorded verdicts. */
export function verdictDiffs(recorded, cases) {
  const diffs = [];
  const byId = new Map();
  for (const row of recorded) {
    const item = snapshot(row);
    if (byId.has(item.id)) diffs.push(`recorded duplicate id ${item.id}`);
    byId.set(item.id, item);
  }
  const seen = new Set();
  for (const row of cases) {
    const got = snapshot(row);
    if (seen.has(got.id)) diffs.push(`duplicate id ${got.id}`);
    seen.add(got.id);
    const want = byId.get(got.id);
    if (!want) {
      diffs.push(`${got.id}: not recorded`);
      continue;
    }
    if (want.ok !== got.ok || (!want.ok && want.code !== got.code)) {
      diffs.push(`${got.id}: recorded ${label(want)} generated ${label(got)}`);
    }
  }
  for (const row of recorded) {
    if (!seen.has(row.id)) diffs.push(`${row.id}: missing from the generated cases`);
  }
  if (recorded.length !== cases.length) {
    diffs.push(`count recorded ${recorded.length} generated ${cases.length}`);
  }
  return diffs;
}
