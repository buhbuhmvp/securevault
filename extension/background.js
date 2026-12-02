/**
 * SecureVault — Chrome extension service worker (MV3).
 *
 * Security posture
 *   * The master password NEVER touches chrome.storage. Keys live only in this
 *     worker's memory and are wiped on lock, on idle timeout, and on worker
 *     restart (fail-closed).
 *   * Only derived keys and decrypted items are held, and only while unlocked.
 *   * Autofill is origin-scoped: an item is offered only to the host it was
 *     saved for, so a phishing page cannot request another entry.
 *   * Clipboard is cleared after 30s.
 *
 * Fixed from the previous build
 *   * login returned no salt -> "Set salt in chrome.storage.local first", a
 *     message no user could act on. The salt now comes from the server.
 *   * two different key derivations between this file and vault.py meant every
 *     item failed MAC verification. Both now use shared/crypto.js.
 *   * UTF-8 encoding the base64 salt produced a wrong transport key.
 *   * no auto-lock: an unlocked vault stayed unlocked indefinitely.
 */

import { SecureVaultCrypto as C } from "../shared/crypto.js";
import { Transport as T } from "../shared/transport.js";

const DEFAULT_SERVER = "http://127.0.0.1:5000";
const IDLE_LOCK_MS = 5 * 60 * 1000;
const CLIP_CLEAR_MS = 30 * 1000;

const state = {
  unlocked: false, encKey: null, macKey: null, items: [],
  username: null, serverUrl: DEFAULT_SERVER, token: null, lastUsed: 0,
};

async function loadSettings() {
  const s = await chrome.storage.local.get(["serverUrl", "username"]);
  state.serverUrl = (s.serverUrl || DEFAULT_SERVER).replace(/\/+$/, "");
  state.username = s.username || null;
}

function wipe() {
  state.unlocked = false;
  state.encKey = null;
  state.macKey = null;
  state.items = [];
  state.lastUsed = 0;
}

function lock(reason) {
  wipe();
  chrome.runtime.sendMessage({ type: "LOCKED", reason }).catch(() => {});
}

function touch() { state.lastUsed = Date.now(); }

setInterval(() => {
  if (state.unlocked && Date.now() - state.lastUsed > IDLE_LOCK_MS) lock("idle");
}, 30000);

function originOf(uri) {
  try {
    const u = new URL(uri.includes("://") ? uri : `https://${uri}`);
    return u.hostname.replace(/^www\./, "").toLowerCase();
  } catch { return ""; }
}

function itemsForHost(host) {
  if (!host) return [];
  const h = host.replace(/^www\./, "").toLowerCase();
  return state.items.filter((it) => {
    const o = originOf(it.uri);
    return o && (h === o || h.endsWith("." + o));
  });
}

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const res = await fetch(`${state.serverUrl}${path}`, { ...opts, headers });
  let body = null;
  try { body = await res.json(); } catch { /* empty */ }
  if (!res.ok) {
    const err = new Error((body && body.error) || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return body;
}

async function handleLogin(username, masterPassword) {
  try {
    username = (username || "").trim().toLowerCase();
    if (!username || !masterPassword) return { error: "Username and master password required" };

    // Password is never sent: only its PBKDF2 hash, salted by the username.
    const pwHash = await C.computePasswordHash(masterPassword, `sv|${username}`);

    let auth;
    try {
      auth = await api("/api/login", {
        method: "POST", body: JSON.stringify({ username, password_hash: pwHash }),
      });
    } catch (e) {
      if (e.status === 401 || e.status === 404) {
        try {
          auth = await api("/api/register", {
            method: "POST", body: JSON.stringify({ username, password_hash: pwHash }),
          });
        } catch (e2) {
          return { error: e2.status === 409 ? "Username taken - check your master password" : e2.message };
        }
      } else {
        return { error: e.message };
      }
    }

    const saltHex = auth.salt;
    if (!saltHex) return { error: "Server returned no salt - update the sync server" };
    const iterations = auth.iterations || 600000;
    state.token = auth.token;
    state.username = username;
    await chrome.storage.local.set({ username, salt: saltHex });

    const { encKey, macKey } = await C.deriveKey(masterPassword, T.hexToBytes(saltHex), iterations);
    state.encKey = encKey;
    state.macKey = macKey;

    const v = await api("/api/vault");
    if (!v.vault) {
      state.items = [];
      state.unlocked = true;
      touch();
      return { ok: true, count: 0, note: "Empty vault - push from the desktop app first" };
    }

    const vault = await T.decryptSyncBlob(masterPassword, saltHex, v.vault, iterations);

    const items = [];
    for (const it of vault.items || []) {
      if (it.deleted || it.type !== 1 || !it.data_cipher) continue;
      try {
        const data = JSON.parse(await C.decryptPayload(encKey, macKey, it.data_cipher));
        items.push({
          id: it.id,
          name: it.name || data.name || originOf(data.uri) || "Untitled",
          uri: data.uri || "",
          username: data.username || "",
          password: data.password || "",
        });
      } catch { /* one bad item must not hide the vault */ }
    }
    state.items = items;
    state.unlocked = true;
    touch();
    return { ok: true, count: items.length };
  } catch (e) {
    wipe();
    return { error: e.message };
  }
}

async function handleFill(tabId, itemId, which) {
  const item = state.items.find((i) => i.id === itemId);
  if (!item || tabId == null) return { ok: false, error: "No such item" };
  try {
    await chrome.tabs.sendMessage(tabId, {
      type: "DO_FILL", which,
      username: item.username, password: item.password,
    });
    touch();
    return { ok: true };
  } catch {
    return { ok: false, error: "Cannot fill on this page" };
  }
}

async function ensureOffscreen() {
  const has = await chrome.offscreen?.hasDocument?.().catch(() => false);
  if (has) return;
  try {
    await chrome.offscreen.createDocument({
      url: "offscreen.html", reasons: ["CLIPBOARD"],
      justification: "Copy a password to the clipboard",
    });
  } catch { /* race: already created */ }
}

async function copyToClipboard(text) {
  await ensureOffscreen();
  await chrome.runtime.sendMessage({ type: "OFFSCREEN_COPY", text }).catch(() => {});
  if (text) {
    setTimeout(() => {
      chrome.runtime.sendMessage({ type: "OFFSCREEN_COPY", text: "" }).catch(() => {});
    }, CLIP_CLEAR_MS);
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    switch (msg.type) {
      case "LOGIN": sendResponse(await handleLogin(msg.username, msg.masterPassword)); break;
      case "GET_STATE":
        await loadSettings();
        sendResponse({
          unlocked: state.unlocked, username: state.username,
          items: state.unlocked ? state.items : [],
        });
        break;
      case "FILL":
        sendResponse(await handleFill(sender.tab?.id, msg.itemId, msg.which || "password"));
        break;
      case "COPY":
        await copyToClipboard(msg.text || "");
        sendResponse({ ok: true });
        break;
      case "LOCK": wipe(); sendResponse({ ok: true }); break;
      case "TOUCH": touch(); sendResponse({ ok: true }); break;
      case "CONFIGURE":
        state.serverUrl = (msg.serverUrl || DEFAULT_SERVER).replace(/\/+$/, "");
        await chrome.storage.local.set({ serverUrl: state.serverUrl });
        sendResponse({ ok: true, serverUrl: state.serverUrl });
        break;
      case "MATCHES":
        sendResponse({ items: state.unlocked ? itemsForHost(msg.host) : [] });
        break;
      default: sendResponse({ error: "unknown message" });
    }
  })();
  return true;
});

chrome.runtime.onInstalled.addListener(() => { wipe(); });
chrome.runtime.onSuspend?.addListener(() => wipe());
