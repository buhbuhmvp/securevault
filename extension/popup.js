/**
 * SecureVault popup controller.
 *
 * Notes
 *   * The popup is a MODULE (type="module") so it can import the shared crypto
 *     only where needed; all crypto runs in the service worker, never here.
 *   * Every string that reaches innerHTML goes through escapeHtml, or better,
 *     is set via textContent. Vault item names are attacker-influenceable if a
 *     sync source is compromised, so this matters.
 */

const $ = (id) => document.getElementById(id);

const el = {
  pill: $("state-pill"),
  loginView: $("login-view"),
  vaultView: $("vault-view"),
  username: $("username"),
  master: $("master"),
  loginBtn: $("login-btn"),
  loginStatus: $("login-status"),
  search: $("search"),
  items: $("items"),
  lockBtn: $("lock-btn"),
  cfgToggle: $("cfg-toggle"),
  cfgBox: $("cfg-box"),
  server: $("server"),
  cfgSave: $("cfg-save"),
  toast: $("toast"),
};

let allItems = [];

function toast(text) {
  el.toast.textContent = text;
  el.toast.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.toast.classList.remove("show"), 1700);
}

function setStatus(node, text, kind) {
  node.className = "status " + kind;
  node.textContent = text;
  node.classList.remove("hidden");
}

function setLocked(locked) {
  el.pill.textContent = locked ? "Locked" : "Unlocked";
  el.pill.className = "pill " + (locked ? "locked" : "open");
  el.loginView.classList.toggle("hidden", !locked);
  el.vaultView.classList.toggle("hidden", locked);
  el.lockBtn.classList.toggle("hidden", locked);
  if (!locked) el.search.focus();
}

function hueFor(str) {
  let h = 0;
  for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) % 360;
  return h;
}

function initial(name) {
  return (name || "?").trim().charAt(0).toUpperCase() || "?";
}

function render(list) {
  el.items.textContent = "";
  if (!list.length) {
    const d = document.createElement("div");
    d.className = "empty";
    const b = document.createElement("b");
    b.textContent = allItems.length ? "No matches" : "Vault is empty";
    d.appendChild(b);
    d.appendChild(document.createTextNode(
      allItems.length ? "Try a different search." : "Push your vault from the desktop app, then unlock again."));
    el.items.appendChild(d);
    return;
  }

  for (const item of list) {
    const row = document.createElement("div");
    row.className = "item";

    const av = document.createElement("div");
    av.className = "avatar";
    const h = hueFor(item.name || item.uri || "x");
    av.style.background = `hsl(${h} 72% 62%)`;
    av.textContent = initial(item.name || item.uri);

    const meta = document.createElement("div");
    meta.className = "meta";
    const n = document.createElement("div");
    n.className = "n";
    n.textContent = item.name || "Untitled";
    const u = document.createElement("div");
    u.className = "u";
    u.textContent = item.username || item.uri || "";
    meta.appendChild(n);
    meta.appendChild(u);

    const acts = document.createElement("div");
    acts.className = "acts";

    for (const [label, kind] of [["User", "username"], ["Pass", "password"]]) {
      const b = document.createElement("button");
      b.className = "icon-btn";
      b.textContent = label;
      b.title = `Fill ${kind}`;
      b.onclick = (e) => {
        e.stopPropagation();
        chrome.runtime.sendMessage({ type: "FILL", itemId: item.id, which: kind })
          .then((r) => toast(r && r.ok ? `${label} filled` : "Cannot fill here"));
      };
      acts.appendChild(b);
    }

    const cp = document.createElement("button");
    cp.className = "icon-btn";
    cp.textContent = "Copy";
    cp.title = "Copy password (clears in 30s)";
    cp.onclick = (e) => {
      e.stopPropagation();
      chrome.runtime.sendMessage({ type: "COPY", text: item.password })
        .then(() => toast("Password copied - clears in 30s"));
    };
    acts.appendChild(cp);

    row.appendChild(av);
    row.appendChild(meta);
    row.appendChild(acts);
    row.onclick = () => {
      chrome.runtime.sendMessage({ type: "FILL", itemId: item.id, which: "both" })
        .then((r) => toast(r && r.ok ? "Filled" : "Cannot fill here"));
    };
    el.items.appendChild(row);
  }
}

function filter() {
  const q = el.search.value.trim().toLowerCase();
  if (!q) return render(allItems);
  render(allItems.filter((i) =>
    (i.name || "").toLowerCase().includes(q) ||
    (i.uri || "").toLowerCase().includes(q) ||
    (i.username || "").toLowerCase().includes(q)));
}

async function init() {
  const st = await chrome.runtime.sendMessage({ type: "GET_STATE" });
  allItems = st.items || [];
  setLocked(!st.unlocked);
  if (st.unlocked) render(allItems);
  if (st.username) el.username.value = st.username;
}

el.loginBtn.onclick = async () => {
  const username = el.username.value.trim();
  const master = el.master.value;
  if (!username || !master) return setStatus(el.loginStatus, "Enter a username and master password.", "err");

  el.loginBtn.disabled = true;
  el.loginBtn.textContent = "Deriving keys...";
  setStatus(el.loginStatus, "PBKDF2 600,000 rounds - a second or two.", "note");

  const res = await chrome.runtime.sendMessage({
    type: "LOGIN", username, masterPassword: master,
  });
  el.loginBtn.disabled = false;
  el.loginBtn.textContent = "Unlock vault";

  if (res.error) {
    setStatus(el.loginStatus, res.error, "err");
    return;
  }
  el.master.value = "";
  el.loginStatus.classList.add("hidden");
  await init();
  if (res.note) toast(res.note);
};

el.master.addEventListener("keydown", (e) => {
  if (e.key === "Enter") el.loginBtn.click();
});

el.search.addEventListener("input", filter);

el.lockBtn.onclick = async () => {
  await chrome.runtime.sendMessage({ type: "LOCK" });
  allItems = [];
  el.master.value = "";
  setLocked(true);
  toast("Vault locked");
};

el.cfgToggle.onclick = () => el.cfgBox.classList.toggle("hidden");

el.cfgSave.onclick = async () => {
  const serverUrl = el.server.value.trim() || "http://127.0.0.1:5000";
  const r = await chrome.runtime.sendMessage({ type: "CONFIGURE", serverUrl });
  el.server.value = r.serverUrl;
  toast("Server saved");
};

chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === "LOCKED") {
    allItems = [];
    setLocked(true);
    if (msg.reason === "idle") toast("Locked after inactivity");
  }
});

init();
