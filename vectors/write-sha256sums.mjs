// SHA-256 of every vector file: lowercase hex, two spaces, the file name, LF.
// SHA256SUMS itself is excluded.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));
const names = readdirSync(dir)
  .filter((name) => name.endsWith("-v1.json") || name === "sealed-v2.json")
  .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
let text = "";
for (const name of names) {
  const digest = createHash("sha256").update(readFileSync(path.join(dir, name))).digest("hex");
  text += `${digest}  ${name}\n`;
}
writeFileSync(path.join(dir, "SHA256SUMS"), text);
console.log(`${names.length} vector files`);
