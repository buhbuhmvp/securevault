/**
 * SecureVault mobile crypto — thin wrapper over the SHARED modules.
 *
 * The previous version carried its own copy of the derivation, which drifted
 * from vault.py and made every item fail MAC verification. Both the extension
 * and this app now import the same files, so they cannot drift again.
 *
 * React Native needs a polyfill for crypto.subtle (Hermes has no WebCrypto on
 * older versions) and for btoa/atob. See src/polyfills.js.
 */

import './polyfills';
import { SecureVaultCrypto as C } from './shared/crypto';
import { Transport as T } from './shared/transport';

export const PBKDF2_ITERATIONS = C.PBKDF2_ITERATIONS;

export async function deriveKey(masterPassword, saltHex, iterations = PBKDF2_ITERATIONS) {
  return C.deriveKey(masterPassword, T.hexToBytes(saltHex), iterations);
}

export async function decryptPayload(encKey, macKey, payload) {
  return C.decryptPayload(encKey, macKey, payload);
}

export async function encryptPayload(encKey, macKey, plaintext) {
  return C.encryptPayload(encKey, macKey, plaintext);
}

/** Login hash: PBKDF2(password, "sv|<username>", 600k, 32) -> base64. */
export async function computePasswordHash(password, username) {
  return C.computePasswordHash(password, `sv|${String(username || '').toLowerCase()}`);
}

export async function decryptVaultBlob(masterPassword, saltHex, b64, iterations) {
  return T.decryptSyncBlob(masterPassword, saltHex, b64, iterations);
}

export { T as Transport, C as Crypto };
