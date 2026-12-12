// Shared by the vector generators: the fixed keys, and COSE_Sign1 built byte by byte
// so a case can carry any header or payload, signed under a chosen key.
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";
import { cborMap, encodeCbor } from "@cedulon/cose";

const PKCS8_ED25519 = "302e020100300506032b657004220420";
function keyFromSeed(seedHex) {
  const privateKey = createPrivateKey({ key: Buffer.from(PKCS8_ED25519 + seedHex, "hex"), format: "der", type: "pkcs8" });
  const publicKeyPem = createPublicKey(privateKey).export({ type: "spki", format: "pem" }).toString();
  const spki = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  return { privateKey, publicKeyPem, kid: createHash("sha256").update(spki).digest().subarray(0, 8) };
}

/** RFC 8032 Section 7.1 TEST 1 and TEST 2 seeds: fixtures, never production keys. */
export const ISSUER = keyFromSeed("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
export const OTHER = keyFromSeed("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
export const KEYS = {
  issuer: ISSUER.publicKeyPem,
  other: OTHER.publicKeyPem,
  seeds: "RFC 8032 Section 7.1 TEST 1 (issuer) and TEST 2 (other)",
};

export const hex = (bytes) => Buffer.from(bytes).toString("hex");
export const enc = (value) => Buffer.from(encodeCbor(value));
export const sha256hex = (bytes) => createHash("sha256").update(bytes).digest("hex");
export { cborMap };

export function header({ cty, kid = ISSUER.kid, alg = -19, extra = [] }) {
  return enc(cborMap([[1, alg], [3, cty], [4, new Uint8Array(kid)], ...extra]));
}

export function signSign1(protectedBytes, payload, key = ISSUER, { unprotected = cborMap([]) } = {}) {
  const toBeSigned = enc(["Signature1", new Uint8Array(protectedBytes), new Uint8Array(0), new Uint8Array(payload)]);
  const signature = sign(null, toBeSigned, key.privateKey);
  return enc([new Uint8Array(protectedBytes), unprotected, new Uint8Array(payload), new Uint8Array(signature)]);
}

/** A CBOR map head followed by already-encoded pairs, in the order given. */
export function rawMap(pairs) {
  const n = pairs.length;
  const head = n < 24 ? Buffer.from([0xa0 | n]) : Buffer.from([0xb8, n]);
  return Buffer.concat([head, ...pairs.map(([k, v]) => Buffer.concat([enc(k), Buffer.isBuffer(v) ? v : enc(v)]))]);
}

export const byEncodedKey = (a, b) => Buffer.compare(enc(a[0]), enc(b[0]));

/**
 * A JSON number written in the vector file exactly as `token` (for example `1e0` or
 * `1700000000000.0`). The reference is given the value a JSON parser reads from that token.
 */
const JSON_NUMBER = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$/;
export const raw = (token) => {
  if (!JSON_NUMBER.test(token)) throw new Error(`not a JSON number token: ${token}`);
  return JSON.rawJSON(token);
};

/** The value a verifier reads: every raw token parsed as JSON. */
export function resolveRaw(v) {
  if (JSON.isRawJSON(v)) return JSON.parse(v.rawJSON);
  if (Array.isArray(v)) return v.map(resolveRaw);
  if (v && typeof v === "object" && !(v instanceof Uint8Array)) {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolveRaw(x)]));
  }
  return v;
}

/** Writes a vector file; JSON.stringify writes every raw token as its own text. */
export function writeVectors(url, value) {
  writeFileSync(url, JSON.stringify(value, null, 2) + "\n");
}

/** Record one case with the reference verdict; a throw is recorded as not verified. */
export function recorder(verify) {
  const cases = [];
  const add = (id, note, presented, pin = "issuer") => {
    let ok;
    let threw = false;
    try {
      ok = verify(resolveRaw(presented), KEYS[pin]) === true;
    } catch {
      ok = false;
      threw = true;
    }
    cases.push({ id, note, pin, presented, reference: { ok, ...(threw ? { threw: true } : {}) } });
  };
  return { cases, add };
}
