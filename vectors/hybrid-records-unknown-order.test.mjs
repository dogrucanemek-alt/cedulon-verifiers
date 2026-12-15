// The two supplementary effect extracts. This file is not one of the 116
// published cases and is not listed in SHA256SUMS. The raw text is the
// document order the four verifiers read.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));
const text = readFileSync(path.join(dir, "hybrid-records-unknown-order.json"), "utf8");
const file = JSON.parse(text);

test("the supplementary file keeps the two unknown-member orders", () => {
  assert.equal(file.cases.length, 2);
  assert.equal(file.cases[0].id, "effect-extract/unknown-order-za");
  assert.equal(file.cases[0].kind, "effect-extract");
  assert.equal(file.cases[0].expected.verdict, "refused");
  assert.equal(file.cases[0].expected.code, "pq-suite-mismatch");
  assert.equal(file.cases[0].expected.detail, "unknown-effect-field-z");
  assert.equal(file.cases[1].id, "effect-extract/unknown-order-index");
  assert.equal(file.cases[1].kind, "effect-extract");
  assert.equal(file.cases[1].expected.detail, "unknown-effect-field-2");
  assert.match(text, /"body": \{\s*"z": 1,\s*"a": 1\s*\}/);
  assert.match(text, /"body": \{"-":1,"2":1\}/);
  const published = JSON.parse(readFileSync(path.join(dir, "hybrid-records-v1.json"), "utf8"));
  assert.equal(published.cases.length, 116);
  assert.equal(published.reference.status, "published");
});
