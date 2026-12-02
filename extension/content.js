/**
 * SecureVault content script — autofill + inline match dropdown.
 *
 * Runs in every frame so logins inside iframes work, but the dropdown only
 * renders in the TOP frame to avoid duplicate UI.
 *
 * Hard rules
 *   * Never read the page's existing field values back into the extension.
 *   * Never overwrite a field the user has already typed into during a silent
 *     fill; picking an entry from the dropdown is the explicit override.
 *   * The dropdown lives in a closed shadow root so page CSS cannot restyle or
 *     hide it.
 */

(() => {
  const USER_SELECTORS = [
    'input[autocomplete="username"]',
    'input[type="email"]',
    'input[type="text"][name*="user" i]',
    'input[type="text"][name*="login" i]',
    'input[type="text"][name*="email" i]',
    'input[type="text"][id*="user" i]',
    'input[type="text"][id*="login" i]',
    'input[type="text"][id*="email" i]',
  ];
  const PASS_SELECTORS = [
    'input[type="password"]',
    'input[autocomplete="current-password"]',
  ];

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 8 || r.height < 8) return false;
    const cs = getComputedStyle(el);
    return cs.display !== "none" && cs.visibility !== "hidden" && cs.opacity !== "0";
  }

  function findField(selectors) {
    for (const sel of selectors) {
      for (const el of document.querySelectorAll(sel)) {
        if (isVisible(el)) return el;
      }
    }
    return null;
  }

  function setValue(el, value) {
    const proto = Object.getPrototypeOf(el);
    const desc = Object.getOwnPropertyDescriptor(proto, "value") ||
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
    if (desc && desc.set) desc.set.call(el, value); else el.value = value;
    el.dispatchEvent(new InputEvent("input", { bubbles: true, data: value }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true }));
  }

  function fill(which, username, password, force) {
    const userField = findField(USER_SELECTORS);
    const passField = findField(PASS_SELECTORS);
    let filled = 0;
    if ((which === "both" || which === "username") && userField) {
      if (force || !userField.value) { setValue(userField, username || ""); filled++; }
    }
    if ((which === "both" || which === "password") && passField) {
      setValue(passField, password || "");
      filled++;
    }
    return filled;
  }

  // ---- inline dropdown ------------------------------------------------
  let host = null;
  let panel = null;

  function removeDropdown() {
    if (host) { host.remove(); host = null; panel = null; }
  }

  function showDropdown(anchor, items, onPick) {
    removeDropdown();
    if (!items.length) return;
    const r = anchor.getBoundingClientRect();
    host = document.createElement("div");
    host.style.cssText = `position:fixed;z-index:2147483647;left:${Math.max(8, r.left)}px;` +
      `top:${r.bottom + 4}px;width:${Math.max(240, Math.min(360, r.width))}px;`;
    panel = host.attachShadow({ mode: "closed" });
    const root = document.createElement("div");
    root.style.cssText = "font:13px/1.4 -apple-system,Segoe UI,sans-serif;background:#12141a;" +
      "border:1px solid #2a2f3d;border-radius:10px;box-shadow:0 12px 32px rgba(0,0,0,.55);" +
      "overflow:hidden;color:#e6e9f0";
    const head = document.createElement("div");
    head.textContent = "SecureVault";
    head.style.cssText = "padding:7px 11px;font-size:10px;letter-spacing:.9px;" +
      "text-transform:uppercase;color:#7b8496;background:#0d0f14;border-bottom:1px solid #21252f";
    root.appendChild(head);
    for (const it of items) {
      const row = document.createElement("div");
      row.style.cssText = "padding:9px 11px;cursor:pointer;border-bottom:1px solid #1b1f28;" +
        "display:flex;flex-direction:column;gap:2px";
      row.onmouseenter = () => { row.style.background = "#1b2130"; };
      row.onmouseleave = () => { row.style.background = "transparent"; };
      const t = document.createElement("div");
      t.textContent = it.name || it.uri;
      t.style.cssText = "font-weight:600;color:#dfe4ee";
      const u = document.createElement("div");
      u.textContent = it.username || "";
      u.style.cssText = "font-size:11px;color:#828b9e";
      row.appendChild(t);
      row.appendChild(u);
      row.onclick = () => { onPick(it); removeDropdown(); };
      root.appendChild(row);
    }
    host.appendChild(root);
    document.documentElement.appendChild(host);
  }

  let debounce = null;
  document.addEventListener("focusin", (e) => {
    if (window.top !== window) return;                 // top frame only
    const t = e.target;
    if (!t || t.tagName !== "INPUT") return;
    let isLoginField = t.type === "password";
    if (!isLoginField) {
      for (const s of USER_SELECTORS) {
        try { if (t.matches(s)) { isLoginField = true; break; } } catch { /* bad selector */ }
      }
    }
    if (!isLoginField) return;
    clearTimeout(debounce);
    debounce = setTimeout(async () => {
      try {
        const res = await chrome.runtime.sendMessage({
          type: "MATCHES", host: location.hostname });
        if (res && res.items && res.items.length) {
          showDropdown(t, res.items, (it) => fill("both", it.username, it.password, true));
        }
      } catch { /* extension context invalidated */ }
    }, 120);
  }, true);

  document.addEventListener("mousedown", (e) => {
    if (host && !host.contains(e.target)) removeDropdown();
  }, true);

  window.addEventListener("scroll", removeDropdown, { passive: true });

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg.type === "DO_FILL") {
      const n = fill(msg.which || "both", msg.username, msg.password, false);
      sendResponse({ filled: n });
      return;
    }
    if (msg.type === "HAS_FIELD") {
      sendResponse({
        hasUsername: !!findField(USER_SELECTORS),
        hasPassword: !!findField(PASS_SELECTORS),
      });
    }
  });
})();
