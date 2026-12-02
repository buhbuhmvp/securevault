/**
 * SecureVault sync transport — JS side.
 *
 * The vault blob on the server is:
 *   nonce(12) || AES-GCM-256 ciphertext
 * keyed by PBKDF2-HMAC-SHA256(master_password, raw_salt, iterations, dkLen=32)
 *
 * BUGS THIS REPLACES (all silently "worked" until decryption):
 *   1. `enc.encode(stored.salt)` UTF-8-encodes the base64 TEXT of the salt
 *      instead of the salt's raw bytes -> completely different key.
 *   2. `atob(b64).split('').map(c => c.charCodeAt(0))` on a large binary blob
 *      is lossy for values > 255 once the string has been treated as text, and
 *      O(n) string building. Decode to a Uint8Array directly.
 *   3. No integrity check on the nonce length (must be exactly 12 for GCM).
 */

const TE = new TextEncoder();
const TD = new TextDecoder();

/** hex ("a1b2...") -> Uint8Array. The server returns salt as hex. */
export function hexToBytes(hex) {
  const s = String(hex).trim();
  if (s.length % 2) throw new Error("hex string has odd length");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes))
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** base64 -> Uint8Array, binary-safe. */
export function b64ToBytes(b64) {
  const bin = atob(String(b64));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Uint8Array -> base64, chunked so large vaults do not blow the arg limit. */
export function bytesToB64(bytes) {
  const arr = new Uint8Array(bytes);
  let s = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < arr.length; i += CHUNK) {
    s += String.fromCharCode.apply(null, arr.subarray(i, i + CHUNK));
  }
  return btoa(s);
}

function ab(bytes) {
  const u = new Uint8Array(bytes);
  return u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength);
}

/**
 * Derive the transport key exactly as sync_client.py does:
 *   hashlib.pbkdf2_hmac("sha256", password, salt, iters)   # dkLen = 32
 * Note Python passes password first, salt second - same order as WebCrypto's
 * importKey(password) + salt param, so NO swap here (unlike the item keys).
 */
export async function deriveSyncKey(masterPassword, rawSalt, iterations = 600000) {
  const saltBytes = typeof rawSalt === "string" ? hexToBytes(rawSalt) : new Uint8Array(rawSalt);
  if (saltBytes.length === 0) throw new Error("empty salt");
  const km = await crypto.subtle.importKey(
    "raw", TE.encode(masterPassword), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: ab(saltBytes), iterations, hash: "SHA-256" },
    km, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
}

/** Decrypt a server vault blob (base64 nonce||ct) to its JSON object. */
export async function decryptSyncBlob(masterPassword, rawSalt, b64blob, iterations = 600000) {
  const blob = b64ToBytes(b64blob);
  if (blob.length < 13) throw new Error(`vault blob too short (${blob.length} bytes)`);
  const nonce = blob.slice(0, 12);
  const ct = blob.slice(12);
  const key = await deriveSyncKey(masterPassword, rawSalt, iterations);
  let pt;
  try {
    pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: ab(nonce) }, key, ab(ct));
  } catch {
    throw new Error("vault decryption failed - wrong master password or wrong salt");
  }
  return JSON.parse(TD.decode(pt));
}

export const Transport = {
  hexToBytes, bytesToHex, b64ToBytes, bytesToB64, deriveSyncKey, decryptSyncBlob,
};
