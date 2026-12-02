# 🔐 SecureVault

End-to-end encrypted password manager: desktop vault, sync server, Chrome
extension and Android app. The server only ever stores ciphertext.

| Component | Tech | Entry point |
|---|---|---|
| Desktop vault | Python + PyQt5 | `vault.py` |
| Sync server | Flask + SQLite | `server/server.py` |
| Chrome extension | Manifest V3, ES modules | `extension/` |
| Android / iOS app | React Native + Expo | `mobile/` |
| **Shared crypto** | byte-identical in Python + JS | `shared/` |

---

## Crypto

**Item payload** (`vault.py` ⇄ `shared/crypto.js`)

```
master  = PBKDF2-SHA256(password, salt, 600 000, 64 bytes)
encKey  = PBKDF2-SHA256("enc", master, 1, 32)      # note: label is PASSWORD
macKey  = PBKDF2-SHA256("mac", master, 1, 32)
payload = "2." + b64(iv16) + "." + b64(AES-256-CBC) + "." + b64(HMAC-SHA256(iv||ct))
```

Encrypt-then-MAC. The MAC is verified **before** decryption — decrypting
unverified ciphertext is how padding oracles are built.

**Transport** (`sync_client.py` ⇄ `shared/transport.js`)

```
key  = PBKDF2-SHA256(password, raw_salt, 600 000, 32)
blob = nonce(12) || AES-256-GCM(payload)
```

**Login** — the master password is never transmitted. Only
`PBKDF2(password, "sv|<username>", 600 000, 32)`, which the server re-hashes with
its per-user salt into a stored verifier.

---

## Bugs fixed in this pass

Each of these made the product non-functional or insecurely functional:

| # | Defect | Effect |
|---|---|---|
| 1 | Extension/app derived keys differently from `vault.py` | **every** item failed MAC verification |
| 2 | Login never returned the salt | extension could never unlock ("Set salt in chrome.storage.local first") |
| 3 | `atob(b64).split('')` binary decode | corrupted non-ASCII bytes |
| 4 | base64 salt passed to `TextEncoder` | wrong transport key — GCM decryption always failed |
| 5 | 8-byte IV used with AES-CBC | invalid IV length |
| 6 | `crypto.js` used in a module context without exports | keys came back `undefined` |
| 7 | Mobile stored the master password via `SecureStore.setItemAsync('masterPassword', …)` | **the password, in the clear, on disk** |
| 8 | Biometric unlock never passed the password to `loadVault()` | nothing ever decrypted |
| 9 | `VaultScreen` read `item.data.username` on flat items | crashed on render |
| 10 | No auto-lock anywhere | an unlocked vault stayed unlocked forever |
| 11 | Server ran `debug=True` on `0.0.0.0` | Werkzeug debugger = RCE if reachable |
| 12 | Server used `!=` on the verifier | timing oracle for forging it |
| 13 | No login rate limiting | short passwords brute-forceable |
| 14 | Extension icons referenced but absent | extension failed to load |
| 15 | `innerHTML` built from vault item names | XSS if a sync source is hostile |

---

## Tests

66 assertions across four suites. Run all:

```bash
python shared/test_crypto.py     # 16 — Python crypto + JS→Py interop
node   shared/crypto.test.mjs    # 25 — JS crypto + Py→JS interop
node   shared/transport.test.mjs #  7 — GCM transport, salt encoding
python shared/test_e2e.py        # 18 — real server, full push/fetch/decrypt
```

The interop tests are the important ones: they decrypt payloads produced by the
*other* language, which is the only way to catch a derivation drift.

---

## Quick start

### Option A — the exe (starts server + vault together)

```
dist\SecureVault\SecureVault.exe
```

or double-click `SecureVault.cmd` in the project root.

The launcher starts the sync server, waits for `/api/health` to answer, then
opens the vault. When the vault window closes the server it started is stopped
again, so no port is left open. If a server is already running it reuses it
instead of fighting for the socket.

```
SecureVault.exe                    # server + vault
SecureVault.exe --server-only      # server only (extension/phone only)
SecureVault.exe --vault-only       # vault only (server already up)
SecureVault.exe --port 5001        # alternate port
SecureVault.exe --no-stop          # leave the server running on exit
```

Every run logs to `%LOCALAPPDATA%\SecureVault\launcher.log`.

**Rebuild:** `python build_exe.py` (add `--debug` for a console build).
Requires `pip install pyinstaller pyqt5 cryptography flask flask-cors pyotp requests`.

### Option B — from source

```bash
# 1. server
pip install -r server/requirements.txt
python server/server.py                 # binds 0.0.0.0:5000

# 2. desktop vault
pip install -r requirements.txt
python vault.py                         # create master password, then Menu -> Sync -> Push

# 3. extension
#    chrome://extensions -> Developer mode -> Load unpacked -> extension/
#    Enter username + master password. It registers on first use.

# 4. mobile
cd mobile && npm install && npx expo start
```

**Server URL for each client**

- Extension: `http://127.0.0.1:5000`
- Android emulator: `http://10.0.2.2:5000` (default)
- Real phone: your PC's LAN or Tailscale address, e.g. `http://100.108.133.32:5000`

The extension only has host permission for `127.0.0.1`/`localhost` by default. To
use a LAN address, add it to `host_permissions` in `extension/manifest.json`.

---

## Security posture

- Master password: never stored, never transmitted, held in memory only.
- Keys: memory only; wiped on lock, idle timeout (5 min), worker restart.
- Autofill: origin-scoped. An item is offered only to the host it was saved for.
- Clipboard: cleared after 30 s.
- Sessions: 7-day TTL, `POST /api/revoke` drops them all.
- Login lockout: 5 failures, then exponential backoff per IP.

### Known limits — read before trusting this with anything important

- **No independent security review.** The crypto primitives are standard, the
  composition has not been audited.
- **No forward secrecy.** Changing the master password requires re-encrypting the
  vault; there is no key-rotation story beyond that.
- **The server is trusted to serve the right salt.** Whoever controls the server
  could return a different salt and cause a lockout or a wrong-key decrypt. It
  cannot read the vault, but it can deny service.
- **`num_thread`/timing side channels** on the desktop GUI are not addressed.
- **Autofill does not verify the page origin against the saved URI at fill time**
  — it uses the host the popup was opened for. A compromised page cannot read
  other entries, but it can request its own.
- **Android release signing** is not configured; `expo start` is a dev client.

For everyday use, a mature audited manager (Bitwarden, KeePassXC, 1Password) is
still the safer choice. This is a solid engineering exercise with real crypto —
not a hardened product.

---

## Layout

```
vault.py               desktop vault + CLI (crypto, DB, PyQt5 GUI)
server/server.py       Flask sync API (ciphertext only)
sync_client.py         desktop -> server push/pull
shared/crypto.js       item crypto, JS (used by extension + mobile)
shared/transport.js    GCM transport, JS
shared/test_*.py|mjs   test suites
extension/             MV3 extension
mobile/                React Native app
_backup_20261117/      files replaced in this pass
```

MIT — educational use.
