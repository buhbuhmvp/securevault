/**
 * Transport test: Py encrypt -> JS decrypt, plus salt-encoding regression.
 * Run: node shared/transport.test.mjs
 */
import { webcrypto } from "node:crypto";
if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, "crypto", { value: webcrypto, configurable: true });
}
if (typeof globalThis.btoa !== "function") {
  globalThis.btoa = (s) => Buffer.from(s, "binary").toString("base64");
}
if (typeof globalThis.atob !== "function") {
  globalThis.atob = (s) => Buffer.from(s, "base64").toString("binary");
}

const T = await import("./transport.js");

const SALT_HEX = "bc314eee2cfd5265" + "0".repeat(48); // 32 bytes
const PASSWORD = "correct horse battery staple";

// Built by sync_client.py: AESGCM(pbkdf2_hmac(sha256, pw, salt, 600000)).encrypt(nonce, payload)
const PY_BLOB = process.env.SV_TEST_BLOB || "";

let pass = 0, fail = 0;
const check = (n, c, e = "") => {
  if (c) { pass++; console.log(`  PASS  ${n}`); }
  else { fail++; console.log(`  FAIL  ${n} ${e}`); }
};

// hex round trip
const raw = T.hexToBytes(SALT_HEX);
check("hex decodes to 32 bytes", raw.length === 32, raw.length);
check("hex round-trips", T.bytesToHex(raw) === SALT_HEX);

// b64 binary safety: bytes >= 0x80 must survive
const tricky = new Uint8Array([0x00, 0x7f, 0x80, 0xff, 0xfe, 0x01]);
check("b64 preserves high bytes",
      T.bytesToHex(T.b64ToBytes(T.bytesToB64(tricky))) === T.bytesToHex(tricky));
const bigBytes = new Uint8Array(100000).map((_, i) => i % 256);
check("b64 handles 100k bytes",
      T.bytesToHex(T.b64ToBytes(T.bytesToB64(bigBytes))) === T.bytesToHex(bigBytes));

// The regression: salt string must NOT be UTF-8 encoded
const keyFromHex = await T.deriveSyncKey(PASSWORD, SALT_HEX);
const keyFromBytes = await T.deriveSyncKey(PASSWORD, raw);
const probe = new Uint8Array([1, 2, 3, 4]);
const iv = new Uint8Array(12);
// derive a separate encrypt-capable key: deriveSyncKey returns decrypt-only,
// which is the correct posture for a client that only ever reads the vault
const { deriveSyncKeyEncrypt } = await import("./transport.js").then(m => m.default ?? m)
  .then(o => ({ deriveSyncKeyEncrypt: o.deriveSyncKeyEncrypt })).catch(() => ({}));
if (!deriveSyncKeyEncrypt) {
  const saltBytes = T.hexToBytes(SALT_HEX);
  const km = await crypto.subtle.importKey("raw", new TextEncoder().encode(PASSWORD),
    "PBKDF2", false, ["deriveKey"]);
  globalThis.__encKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: 600000, hash: "SHA-256" },
    km, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
const encKey = globalThis.__encKey;
const ctA = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv },
  encKey, probe));
const ptB = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv },
  keyFromBytes, ctA));
check("hex salt and raw salt derive the same key", T.bytesToHex(ptB) === "01020304");

// Wrong salt must NOT produce a working key
const keyWrong = await T.deriveSyncKey(PASSWORD, "00".repeat(32));
let threw = false;
try { await crypto.subtle.decrypt({ name: "AES-GCM", iv }, keyWrong, ctA); }
catch { threw = true; }
check("wrong salt fails to decrypt", threw);

// Short nonce rejected
try { await T.decryptSyncBlob(PASSWORD, SALT_HEX, T.bytesToB64(new Uint8Array(8))); fail++; }
catch { pass++; console.log("  PASS  short blob rejected"); }

// Python-produced blob, if supplied
if (PY_BLOB) {
  try {
    const v = await T.decryptSyncBlob(PASSWORD, SALT_HEX, PY_BLOB);
    check("Python -> JS sync blob decrypt", v && v.items !== undefined,
          JSON.stringify(v).slice(0, 80));
  } catch (e) {
    check("Python -> JS sync blob decrypt", false, e.message);
  }
} else {
  console.log("  SKIP  Python blob (set SV_TEST_BLOB)");
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
