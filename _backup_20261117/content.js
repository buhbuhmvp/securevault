chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === "DO_FILL") fillCredentials(msg.username, msg.password);
});

function fillCredentials(username, password) {
  const usernameSelectors = [
    'input[type="email"]', 'input[type="text"][name*="user" i]',
    'input[type="text"][name*="login" i]', 'input[type="text"][name*="email" i]',
    'input[type="text"][id*="user" i]', 'input[type="text"][id*="login" i]',
    'input[type="text"][autocomplete="username"]',
  ];
  const passwordSelectors = ['input[type="password"]', 'input[autocomplete="current-password"]'];
  let userField = null;
  for (const sel of usernameSelectors) {
    const el = document.querySelector(sel);
    if (el && isVisible(el)) { userField = el; break; }
  }
  let passField = null;
  for (const sel of passwordSelectors) {
    const el = document.querySelector(sel);
    if (el && isVisible(el)) { passField = el; break; }
  }
  if (userField) setValue(userField, username);
  if (passField) setValue(passField, password);
}

function isVisible(el) {
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0 && getComputedStyle(el).display !== "none";
}

function setValue(el, value) {
  const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
    window.HTMLInputElement.prototype, "value").set;
  nativeInputValueSetter.call(el, value);
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}
