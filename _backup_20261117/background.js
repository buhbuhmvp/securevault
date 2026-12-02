let vaultState = {
  unlocked: false, encKey: null, macKey: null, items: [],
  serverUrl: "http://localhost:5000", token: null, username: null,
};

chrome.storage.local.get(["serverUrl", "token", "username"], (r) => {
  if (r.token) {
    vaultState.serverUrl = r.serverUrl || "http://localhost:5000";
    vaultState.token = r.token; vaultState.username = r.username;
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "LOGIN") { handleLogin(msg.username, msg.masterPassword).then(sendResponse); return true; }
  if (msg.type === "GET_ITEMS") { sendResponse({ items: vaultState.items, unlocked: vaultState.unlocked }); return; }
  if (msg.type === "FILL") { handleFill(sender.tab.id, msg.itemId); sendResponse({ ok: true }); return; }
  if (msg.type === "LOCK") {
    vaultState.unlocked = false; vaultState.encKey = null;
    vaultState.macKey = null; vaultState.items = [];
    sendResponse({ ok: true }); return;
  }
  if (msg.type === "CONFIGURE") {
    vaultState.serverUrl = msg.serverUrl;
    chrome.storage.local.set({ serverUrl: msg.serverUrl });
    sendResponse({ ok: true }); return;
  }
});

async function handleLogin(username, masterPassword) {
  try {
    const stored = await new Promise(r => chrome.storage.local.get(["salt"], r));
    if (!stored.salt) return { error: "Set salt in chrome.storage.local first" };
    const pwHash = await SecureVaultCrypto.computePasswordHash(masterPassword, stored.salt);
    const loginRes = await fetch(`${vaultState.serverUrl}/api/login`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password_hash: pwHash }),
    });
    if (!loginRes.ok) { const e = await loginRes.json(); return { error: e.error || "login failed" }; }
    const { token } = await loginRes.json();
    vaultState.token = token; vaultState.username = username;
    chrome.storage.local.set({ token, username });
    const vaultRes = await fetch(`${vaultState.serverUrl}/api/vault`,
      { headers: { Authorization: `Bearer ${token}` } });
    const vaultData = await vaultRes.json();
    if (!vaultData.vault) return { error: "No vault on server" };
    const blob = Uint8Array.from(atob(vaultData.vault), c => c.charCodeAt(0));
    const nonce = blob.slice(0, 12); const ct = blob.slice(12);
    const enc = new TextEncoder();
    const km = await crypto.subtle.importKey(
      "raw", enc.encode(masterPassword), "PBKDF2", false, ["deriveKey"]);
    const syncKey = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: enc.encode(stored.salt), iterations: 600000, hash: "SHA-256" },
      km, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    let vaultJson;
    try {
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, syncKey, ct);
      vaultJson = new TextDecoder().decode(pt);
    } catch (e) { return { error: "Decryption failed" }; }
    const vault = JSON.parse(vaultJson);
    const { encKey, macKey } = await SecureVaultCrypto.deriveKey(masterPassword, stored.salt);
    vaultState.encKey = encKey; vaultState.macKey = macKey;
    const items = [];
    for (const it of vault.items || []) {
      if (it.type !== 1 || it.deleted) continue;
      try {
        const data = JSON.parse(await SecureVaultCrypto.decryptPayload(encKey, macKey, it.data_cipher));
        items.push({ id: it.id, uri: data.uri || "", username: data.username || "", password: data.password || "" });
      } catch (e) {}
    }
    vaultState.items = items; vaultState.unlocked = true;
    return { ok: true, count: items.length };
  } catch (e) { return { error: e.message }; }
}

async function handleFill(tabId, itemId) {
  const item = vaultState.items.find(i => i.id === itemId);
  if (!item) return;
  chrome.tabs.sendMessage(tabId, { type: "DO_FILL",
    username: item.username, password: item.password });
}
