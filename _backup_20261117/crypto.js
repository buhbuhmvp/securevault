const PBKDF2_ITERATIONS = 600000;

async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  const masterKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    keyMaterial, { name: "HMAC", hash: "SHA-256", length: 512 }, true, ["sign", "verify"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", masterKey));
  return { encKey: raw.slice(0, 32), macKey: raw.slice(32, 64) };
}

async function decryptPayload(encKey, macKey, payload) {
  const parts = payload.split(".");
  if (parts.length !== 4 || parts[0] !== "2") throw new Error("bad format");
  const iv = Uint8Array.from(atob(parts[1]), c => c.charCodeAt(0));
  const ct = Uint8Array.from(atob(parts[2]), c => c.charCodeAt(0));
  const mac = Uint8Array.from(atob(parts[3]), c => c.charCodeAt(0));
  const hmacKey = await crypto.subtle.importKey(
    "raw", macKey, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify(
    "HMAC", hmacKey, mac, new Uint8Array([...iv, ...ct]));
  if (!ok) throw new Error("MAC verification failed");
  const aesKey = await crypto.subtle.importKey(
    "raw", encKey, { name: "AES-CBC" }, false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt({ name: "AES-CBC", iv }, aesKey, ct);
  return new TextDecoder().decode(pt);
}

async function computePasswordHash(password, salt) {
  const enc = new TextEncoder();
  const km = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    km, 256);
  return btoa(String.fromCharCode(...new Uint8Array(bits)));
}

window.SecureVaultCrypto = { deriveKey, decryptPayload, computePasswordHash };
