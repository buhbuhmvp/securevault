/**
 * React Native polyfills required by src/shared/*.
 *
 * Hermes has no global `crypto.subtle` on Expo SDK 50, so we pull in
 * react-native-quick-crypto where available and fall back to the pure-JS
 * implementation. `btoa`/`atob` are also missing on Hermes; the shared modules
 * depend on both, and a missing polyfill throws only at unlock time, which
 * reads as "wrong password".
 *
 * IMPORTANT: the fallback is slow for 600k PBKDF2 rounds on device (seconds).
 * That is intentional - it is a work factor, not a bug.
 */

import 'react-native-get-random-values';

if (typeof global.crypto === 'undefined' || !global.crypto.getRandomValues) {
  const { getRandomValues } = require('react-native-get-random-values');
  global.crypto = global.crypto || {};
  global.crypto.getRandomValues = getRandomValues;
}

// Prefer a native WebCrypto implementation when the build provides one.
let subtleInstalled = false;
try {
  const quick = require('react-native-quick-crypto');
  if (quick && quick.subtle) {
    global.crypto.subtle = quick.subtle;
    subtleInstalled = true;
  }
} catch (e) {
  // package not installed - use the JS fallback below
}

if (!subtleInstalled) {
  // @peculiar/webcrypto is a complete, dependency-free SubtleCrypto.
  try {
    const { Crypto } = require('@peculiar/webcrypto');
    const wc = new Crypto();
    global.crypto.subtle = wc.subtle;
  } catch (e) {
    console.warn('SecureVault: no WebCrypto polyfill found; install react-native-quick-crypto');
  }
}

if (typeof global.btoa !== 'function') {
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  global.btoa = (input) => {
    let out = '';
    for (let i = 0; i < input.length; i += 3) {
      const a = input.charCodeAt(i);
      const b = input.charCodeAt(i + 1);
      const c = input.charCodeAt(i + 2);
      const hasB = i + 1 < input.length;
      const hasC = i + 2 < input.length;
      out += B64[a >> 2];
      out += B64[((a & 3) << 4) | (hasB ? b >> 4 : 0)];
      out += hasB ? B64[((b & 15) << 2) | (hasC ? c >> 6 : 0)] : '=';
      out += hasC ? B64[c & 63] : '=';
    }
    return out;
  };
}

if (typeof global.atob !== 'function') {
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  global.atob = (input) => {
    const clean = String(input).replace(/=+$/, '').replace(/[^A-Za-z0-9+/]/g, '');
    let out = '';
    let buffer = 0;
    let bits = 0;
    for (let i = 0; i < clean.length; i++) {
      buffer = (buffer << 6) | B64.indexOf(clean[i]);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out += String.fromCharCode((buffer >> bits) & 0xff);
      }
    }
    return out;
  };
}

export default {};
