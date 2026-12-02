/**
 * Offscreen clipboard bridge.
 *
 * MV3 service workers have no DOM, so navigator.clipboard is unavailable there.
 * An offscreen document is the supported way to write to the clipboard.
 * The worker calls this twice: once with the password, once with "" after 30s
 * so a secret does not linger in clipboard history.
 */

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type !== "OFFSCREEN_COPY") return;
  (async () => {
    try {
      await navigator.clipboard.writeText(msg.text || "");
      sendResponse({ ok: true });
    } catch (e) {
      sendResponse({ ok: false, error: String(e) });
    }
  })();
  return true;
});
