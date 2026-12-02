/**
 * SecureVault shared crypto — JS side.
 *
 * MUST stay byte-identical to derive_keys() / encrypt_aes256() in vault.py.
 * Previous versions of this file used a DIFFERENT derivation (single PBKDF2 →
 * slice) than the desktop app (PBKDF2 → 64-byte master → two 1-iteration
 * PBKDF2 splits), so every payload failed its MAC check with "MAC verification
 * failed". That was silent — the code looked correct on both sides in isolation.
 *
 * The canonical scheme:
 *   1. master = PBKDF2-SHA256(password, salt, iterations, dkLen=64)
 *   2. encKey = PBKDF2-SHA256(master, "enc", iterations=1, dkLen=32)
 *   3. macKey = PBKDF2-SHA256(master, "mac", iterations=1, dkLen=32)
 *   4. payload = "2." + b64(iv[16]) + "." + b64(AES-256-CBC(ct)) + "." + b64(HMAC-SHA256(iv||ct))
 *
 * Encrypt-then-MAC, MAC verified BEFORE decryption (never decrypt unauthenticated
 * ciphertext — that is how padding oracles get built).
 */

export const VERSION = 2;
export const PBKDF2_ITERATIONS = 600000;
export const IV_BYTES = 16;
export const TAG_BYTES = 32;

const TE = new TextEncoder();
const TD = new TextDecoder();

export function b64encode(buf) {
  const bytes = new Uint8Array(buf);
  let s = "";
  // chunked to avoid "too many arguments" on large vaults
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(s);
}

export function b64decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** utf8 string -> ArrayBuffer copy (SubtleCrypto rejects SharedArrayBuffer views) */
function buf(bytes) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

/**
 * Derive the enc/mac key pair exactly as vault.py does.
 * @returns {Promise<{encKey: Uint8Array, macKey: Uint8Array}>}
 */
export async function deriveKey(password, salt, iterations = PBKDF2_ITERATIONS) {
  const saltBytes = typeof salt === "string" ? TE.encode(salt) : new Uint8Array(salt);

  // 1. master = PBKDF2(password, salt, iters, 64 bytes)
  const pwKey = await crypto.subtle.importKey(
    "raw", TE.encode(password), "PBKDF2", false, ["deriveBits"]);
  const master = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    pwKey, 512));

  // 2/3. split via 1-iteration PBKDF2. ARGUMENT ORDER TRAP: Python's
  // pbkdf2_hmac(hash, password, salt, ...) puts password FIRST and salt second.
  // WebCrypto puts the imported key (password) first and salt in params — so the
  // label ("enc"/"mac") is the PASSWORD and the master key is the SALT. Swapping
  // them yields a plausible-looking 32-byte key that never matches vault.py.
  async function split(label) {
    const k = await crypto.subtle.importKey(
      "raw", TE.encode(label), "PBKDF2", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: buf(master), iterations: 1, hash: "SHA-256" },
      k, 256));
  }
  return { encKey: await split("enc"), macKey: await split("mac") };
}

async function aesCbcKey(encKey, usage) {
  return crypto.subtle.importKey("raw", buf(encKey), { name: "AES-CBC" }, false, [usage]);
}

async function hmacKey(macKey) {
  return crypto.subtle.importKey(
    "raw", buf(macKey), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

export async function encryptPayload(encKey, macKey, plaintext, iv) {
  const ivBytes = iv ? new Uint8Array(iv) : crypto.getRandomValues(new Uint8Array(IV_BYTES));
  if (ivBytes.length !== IV_BYTES) throw new Error("IV must be 16 bytes");
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-CBC", iv: buf(ivBytes) }, await aesCbcKey(encKey, "encrypt"),
    TE.encode(plaintext)));
  const hk = await hmacKey(macKey);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", hk, buf(concat(ivBytes, ct))));
  return `2.${b64encode(ivBytes)}.${b64encode(ct)}.${b64encode(mac)}`;
}

export async function decryptPayload(encKey, macKey, payload) {
  if (!payload) return "";
  const parts = String(payload).split(".");
  if (parts.length !== 4 || parts[0] !== "2") throw new Error("Invalid ciphertext format");
  const iv = b64decode(parts[1]);
  const ct = b64decode(parts[2]);
  const mac = b64decode(parts[3]);
  if (iv.length !== IV_BYTES) throw new Error(`Bad IV length ${iv.length}`);

  // Verify BEFORE decrypt — an unauthenticated decrypt is a padding oracle.
  const hk = await hmacKey(macKey);
  const ok = await crypto.subtle.verify("HMAC", hk, buf(mac), buf(concat(iv, ct)));
  if (!ok) throw new Error("MAC verification failed");

  const pt = await crypto.subtle.decrypt(
    { name: "AES-CBC", iv: buf(iv) }, await aesCbcKey(encKey, "decrypt"), buf(ct));
  return TD.decode(pt);
}

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/** Server-side login hash: PBKDF2(password, salt, iters, 32 bytes) -> base64 */
export async function computePasswordHash(password, salt, iterations = PBKDF2_ITERATIONS) {
  const saltBytes = typeof salt === "string" ? TE.encode(salt) : new Uint8Array(salt);
  const km = await crypto.subtle.importKey(
    "raw", TE.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" }, km, 256);
  return b64encode(new Uint8Array(bits));
}

/** Constant-time string compare — for MACs and hashes held as base64. */
export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export const SecureVaultCrypto = {
  deriveKey, encryptPayload, decryptPayload, computePasswordHash,
  b64encode, b64decode, timingSafeEqual,
  PBKDF2_ITERATIONS, IV_BYTES, VERSION,
};

// Classic-script compatibility for the extension (no import support in MV3 content scripts).
if (typeof window !== "undefined") window.SecureVaultCrypto = SecureVaultCrypto;
