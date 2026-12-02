const $ = (id) => document.getElementById(id);

async function init() {
  const res = await chrome.runtime.sendMessage({ type: "GET_ITEMS" });
  if (res.unlocked) showVault(res.items); else showLogin();
}

function showLogin() {
  $("login-view").classList.remove("hidden");
  $("vault-view").classList.add("hidden");
}

function showVault(items) {
  $("login-view").classList.add("hidden");
  $("vault-view").classList.remove("hidden");
  renderItems(items);
}

function renderItems(items) {
  const container = $("items"); container.innerHTML = "";
  const filter = $("search").value.toLowerCase();
  const filtered = items.filter(i =>
    i.uri.toLowerCase().includes(filter) || i.username.toLowerCase().includes(filter));
  if (filtered.length === 0) {
    container.innerHTML = "<div style='padding:12px;color:#888'>No matches</div>"; return;
  }
  for (const item of filtered) {
    const div = document.createElement("div"); div.className = "item";
    div.innerHTML = `<b>${escapeHtml(item.username)}</b><div class="uri">${escapeHtml(item.uri)}</div>`;
    div.onclick = async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      await chrome.runtime.sendMessage({ type: "FILL", itemId: item.id });
      window.close();
    };
    container.appendChild(div);
  }
}

function escapeHtml(s) {
  return (s || "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

$("login-btn").onclick = async () => {
  const u = $("username").value.trim(); const p = $("master").value;
  $("login-status").textContent = "Unlocking...";
  const res = await chrome.runtime.sendMessage({ type: "LOGIN", username: u, masterPassword: p });
  if (res.error) {
    $("login-status").className = "status error"; $("login-status").textContent = res.error;
  } else {
    $("login-status").className = "status ok";
    $("login-status").textContent = `Unlocked ${res.count} items`;
    const r2 = await chrome.runtime.sendMessage({ type: "GET_ITEMS" });
    showVault(r2.items);
  }
};

$("lock-btn").onclick = async () => {
  await chrome.runtime.sendMessage({ type: "LOCK" }); showLogin();
};

$("search").oninput = async () => {
  const r = await chrome.runtime.sendMessage({ type: "GET_ITEMS" });
  renderItems(r.items);
};

init();
