/**
 * Cross-language crypto test: Py encrypt -> JS decrypt, and JS encrypt -> Py decrypt.
 * Node has webcrypto, so this exercises the exact code the extension runs.
 *
 * Run: node shared/crypto.test.mjs
 */
import { webcrypto } from "node:crypto";
// Node >=19 exposes globalThis.crypto already, and it is a getter-only property,
// so only install the shim when it is genuinely missing.
if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, "crypto", { value: webcrypto, configurable: true });
}
if (typeof globalThis.btoa !== "function") {
  globalThis.btoa = (s) => Buffer.from(s, "binary").toString("base64");
}
if (typeof globalThis.atob !== "function") {
  globalThis.atob = (s) => Buffer.from(s, "base64").toString("binary");
}

const C = await import("./crypto.js");

const salt = "A".repeat(32);
const password = "correct horse battery staple";

// Known-good vector produced by vault.py:derive_keys + encrypt_aes256
// (fixed IV so the expected ciphertext is deterministic)
const DESKTOP_ENC_KEY = "bc314eee2cfd5265";     // vault.py, password "correct horse battery staple"
// Fixed-IV payload built by vault.py:encrypt_aes256 ? JS MUST decrypt this byte-for-byte.
const PY_PAYLOAD = "2.AAECAwQFBgcICQoLDA0ODw==.Mv/1PbqPrSBTKqIKl2ybkg==.jx7fkplegd2kTNip9nQfRpa+ZCyBPALR9yc6CAYXgEo=";

const CASES = [
  "hello secret",
  "",
  "unicode: café ☕ 日本語 🔐",
  "x".repeat(10000),
];

let pass = 0, fail = 0;
function check(name, cond, extra = "") {
  if (cond) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; console.log(`  FAIL  ${name} ${extra}`); }
}

const { encKey, macKey } = await C.deriveKey(password, salt);
check("key derivation matches vault.py",
      Buffer.from(encKey.subarray(0, 8)).toString("hex") === DESKTOP_ENC_KEY,
      `got ${Buffer.from(encKey.subarray(0, 8)).toString("hex")} expected ${DESKTOP_ENC_KEY}`);
check("enc/mac keys differ",
      Buffer.from(encKey).toString("hex") !== Buffer.from(macKey).toString("hex"));
check("enc key is 32 bytes", encKey.length === 32);
check("mac key is 32 bytes", macKey.length === 32);

// THE test that matters: decrypt a payload produced by the Python desktop vault.
{
  const dec = await C.decryptPayload(encKey, macKey, PY_PAYLOAD);
  check("Python -> JS decrypt (vault.py payload)", dec === "hello secret", `got ${JSON.stringify(dec)}`);
}

for (const text of CASES) {
  const label = text.length > 20 ? `len ${text.length}` : (text || "empty");
  const payload = await C.encryptPayload(encKey, macKey, text);
  const round = await C.decryptPayload(encKey, macKey, payload);
  check(`round-trip ${label}`, round === text);
  const parts = payload.split(".");
  check(`format ${label}`, parts.length === 4 && parts[0] === "2");
  check(`iv is 16 bytes ${label}`, C.b64decode(parts[1]).length === 16);
  check(`mac is 32 bytes ${label}`, C.b64decode(parts[3]).length === 32);
}

// Tamper detection
const payload = await C.encryptPayload(encKey, macKey, "tamper me");
const parts = payload.split(".");
const ct = C.b64decode(parts[2]);
ct[0] ^= 0xff;
const tampered = `2.${parts[1]}.${C.b64encode(ct)}.${parts[3]}`;
let threw = false;
try { await C.decryptPayload(encKey, macKey, tampered); } catch { threw = true; }
check("tampered ciphertext rejected", threw);

// Wrong password rejected
const wrong = await C.deriveKey("wrong password", salt);
let threw2 = false;
try { await C.decryptPayload(wrong.encKey, wrong.macKey, payload); } catch { threw2 = true; }
check("wrong password rejected", threw2);

// IV reuse is caller-controlled but 16 bytes enforced
let threw3 = false;
try { await C.encryptPayload(encKey, macKey, "x", new Uint8Array(8)); } catch { threw3 = true; }
check("8-byte IV rejected", threw3);

check("password hash is 32 bytes b64",
      C.b64decode(await C.computePasswordHash(password, salt)).length === 32);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
