// Generates cbor-v1.json: raw CBOR inputs for the deterministic decoder of the Cedulon COSE profile,
// each with the result of the published reference decoder (@cedulon/cose@0.21.1, decodeCbor):
// accepted, or refused with the name it reports.
import { writeFileSync } from "node:fs";
import { decodeCbor } from "@cedulon/cose";

const cases = [];
function add(id, note, bytes) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes, "hex");
  let reference;
  try {
    decodeCbor(buf);
    reference = { ok: true };
  } catch (e) {
    reference = { ok: false, name: String(e.message) };
  }
  cases.push({ id, note, hex: buf.toString("hex"), reference });
}

const head = (major, n) => {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
  throw new Error("length");
};
const bstr = (len) => Buffer.concat([head(2, len), Buffer.alloc(len, 0x61)]);
const tstr = (text) => Buffer.concat([head(3, Buffer.byteLength(text)), Buffer.from(text, "utf8")]);
const uint = (n) => head(0, n);

// Input size: five byte strings, the last sized so the whole input is exactly n octets.
const inputOf = (n) => {
  const four = Array.from({ length: 4 }, () => bstr(16000));
  const used = 1 + four.reduce((a, b) => a + b.length, 0);
  return Buffer.concat([Buffer.from([0x85]), ...four, bstr(n - used - 3)]);
};
for (const n of [65535, 65536, 65537]) add(`input-${n}`, `an input of ${n} octets`, inputOf(n));

// Nesting: arrays inside arrays; the innermost item is an integer.
for (const n of [14, 15, 16, 17]) add(`depth-${n}`, `${n} arrays nested, the integer below them`, Buffer.concat([Buffer.alloc(n, 0x81), Buffer.from([0x00])]));

for (const n of [4095, 4096, 4097]) add(`array-${n}`, `an array of ${n} zeros`, Buffer.concat([head(4, n), Buffer.alloc(n, 0x00)]));
for (const n of [4095, 4096, 4097]) add(`map-${n}`, `a map of ${n} pairs with integer keys 0..${n - 1}`, Buffer.concat([head(5, n), ...Array.from({ length: n }, (_, i) => Buffer.concat([uint(i), Buffer.from([0x00])]))]));
for (const n of [16383, 16384, 16385]) add(`tstr-${n}`, `a text string of ${n} UTF-8 octets`, tstr("a".repeat(n)));
add("tstr-16384-two-octet-chars", "a text string of 8192 two-octet characters, 16384 octets", tstr("é".repeat(8192)));
add("tstr-8193-one-octet-chars", "a text string of 8193 one-octet characters, 8193 octets", tstr("a".repeat(8193)));
add("tstr-16384-chars-two-octet", "a text string of 16384 two-octet characters, 32768 octets", tstr("\u00e9".repeat(16384)));
add("tstr-16386-two-octet-chars", "a text string of 8193 two-octet characters, 16386 octets", tstr("é".repeat(8193)));
for (const n of [16383, 16384, 16385]) add(`bstr-${n}`, `a byte string of ${n} octets`, bstr(n));

// Integers at the edges of the range -(2^53-1) through 2^53-1.
for (const [id, hex, note] of [
  ["int-max-safe", "1b001fffffffffffff", "2^53-1"],
  ["int-above-max-safe", "1b0020000000000000", "2^53"],
  ["int-min-safe", "3b001ffffffffffffe", "-(2^53-1)"],
  ["int-below-min-safe", "3b001fffffffffffff", "-2^53"],
  ["int-uint64-max", "1bffffffffffffffff", "2^64-1"],
  ["int-nint64-min", "3bffffffffffffffff", "-2^64"],
  // Encodings that are not the shortest.
  ["int-two-octets-for-5", "1805", "5 in a one-octet argument"],
  ["int-three-octets-for-5", "190005", "5 in a two-octet argument"],
  ["int-five-octets-for-5", "1a00000005", "5 in a four-octet argument"],
  ["int-nine-octets-for-5", "1b0000000000000005", "5 in an eight-octet argument"],
  ["array-length-not-shortest", "980100", "an array of one, length in a one-octet argument"],
  ["map-length-not-shortest", "b8010000", "a map of one pair, length in a one-octet argument"],
  ["tstr-length-not-shortest", "780161", "a text of one octet, length in a one-octet argument"],
  ["bstr-length-not-shortest", "580161", "a byte string of one octet, length in a one-octet argument"],
  // Indefinite lengths, reserved and break.
  ["array-indefinite", "9f00ff", "an indefinite-length array"],
  ["map-indefinite", "bf0000ff", "an indefinite-length map"],
  ["tstr-indefinite", "7f6161ff", "an indefinite-length text string"],
  ["bstr-indefinite", "5f4161ff", "an indefinite-length byte string"],
  ["reserved-28", "1c", "additional information 28"],
  ["reserved-29", "1d", "additional information 29"],
  ["reserved-30", "1e", "additional information 30"],
  ["break-alone", "ff", "a break with nothing open"],
  // Floats and simple values.
  ["float-half", "f93c00", "a half-precision float"],
  ["float-single", "fa3f800000", "a single-precision float"],
  ["float-double", "fb3ff0000000000000", "a double-precision float"],
  ["simple-false", "f4", "false"],
  ["simple-true", "f5", "true"],
  ["simple-null", "f6", "null"],
  ["simple-undefined", "f7", "undefined"],
  ["simple-16", "f0", "simple value 16"],
  ["simple-two-octet", "f820", "simple value 32 in two octets"],
  // Text that is not UTF-8.
  ["utf8-invalid", "62c328", "an invalid continuation octet"],
  ["utf8-overlong", "62c0af", "an overlong encoding"],
  ["utf8-surrogate", "63eda080", "an encoded surrogate"],
  ["utf8-truncated", "61c3", "a two-octet character cut short"],
  // Structure.
  ["empty-input", "", "no octets"],
  ["truncated-array", "8200", "an array of two holding one item"],
  ["truncated-argument", "19", "an integer whose argument is missing"],
  ["trailing-octet", "0000", "one octet after a complete item"],
  ["duplicate-key", "a201000100", "a map with a repeated key"],
  ["key-order-text-before-int", "a26161000100", "a text key before an integer key"],
  ["key-order-long-before-short", "a2186400 0100".replace(" ", ""), "key 100 before key 1"],
  ["key-order-negative-before-positive", "a2200000 00".replace(" ", ""), "key -1 before key 0"],
  ["tag-1", "c100", "a tagged integer"],
  ["tag-18", "d28100", "tag 18 on an array of one"],
  ["map-key-array", "a1810000", "a map whose key is an array"],
]) add(id, note, hex);

// Every head with additional information 28 to 31, alone: reserved values, break and indefinite heads.
for (let major = 0; major < 8; major++) {
  for (const info of [28, 29, 30, 31]) {
    const h = ((major << 5) | info).toString(16).padStart(2, "0");
    add(`head-${major}-${info}`, `major type ${major} with additional information ${info}, alone`, h);
  }
}
add("simple-two-octet-below-32", "simple value 24 in two octets", "f818");

writeFileSync(new URL("./cbor-v1.json", import.meta.url), JSON.stringify({
  format: "cedulon-verifier-vectors/cbor/1",
  reference: "@cedulon/cose@0.21.1 decodeCbor",
  cases,
}, null, 1) + "\n");
console.log(`${cases.length} cases, ${cases.filter((c) => c.reference.ok).length} decode under the reference`);
