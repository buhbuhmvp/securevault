#!/usr/bin/env python3
"""End-to-end test: real server + real vault push + real client decrypt.

Covers the whole chain the three front-ends depend on:
    register -> salt returned -> derive keys -> push AES-GCM vault blob
    -> login again -> fetch blob -> decrypt -> decrypt every item
and checks the security properties that must hold.

Run: python shared/test_e2e.py
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "server"))

import hashlib
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PORT = int(os.environ.get("SV_TEST_PORT", "5099"))
BASE = f"http://127.0.0.1:{PORT}"
DB = os.path.join(HERE, "_test_server.db")

results = []


def check(name, cond, extra=""):
    results.append((name, bool(cond)))
    print(("  PASS  " if cond else "  FAIL  ") + name + ("" if cond else "  " + str(extra)))


def req(path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}


def pw_hash(password, username):
    return base64.b64encode(hashlib.pbkdf2_hmac(
        "sha256", password.encode(), f"sv|{username}".encode(), 600000, 32)).decode()


def derive_item_keys(password, salt):
    master = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000, 64)
    enc = hashlib.pbkdf2_hmac("sha256", b"enc", master, 1, 32)
    mac = hashlib.pbkdf2_hmac("sha256", b"mac", master, 1, 32)
    return enc, mac


def main():
    for p in (DB, DB + "-wal", DB + "-shm"):
        if os.path.exists(p):
            os.remove(p)
    env = dict(os.environ, SV_DB=DB, SV_PORT=str(PORT))
    srv = subprocess.Popen([sys.executable, os.path.join(ROOT, "server", "server.py")],
                           env=env, cwd=ROOT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(60):
            time.sleep(0.25)
            try:
                if req("/api/health")[0] == 200:
                    break
            except Exception:
                pass
        else:
            print("server did not start")
            return 1

        user, pw = "e2e_user", "correct horse battery staple"

        # register
        st, body = req("/api/register", "POST",
                       {"username": user, "password_hash": pw_hash(pw, user)})
        check("register returns 200", st == 200, st)
        token = body.get("token")
        salt_hex = body.get("salt")
        check("register returns a token", bool(token))
        check("register returns the SALT", bool(salt_hex), body)
        check("salt is 32 bytes", salt_hex and len(bytes.fromhex(salt_hex)) == 32)
        salt = bytes.fromhex(salt_hex) if salt_hex else b""

        # build an encrypted vault exactly as sync_client.py does
        enc, mac = derive_item_keys(pw, salt)
        items = []
        for i, (uri, usr, pwd) in enumerate([
            ("https://github.com", "mvinson", "s3cret-one"),
            ("https://mail.example.com", "me@example.com", "pässwörd-☕"),
            ("https://bank.example", "vinsonm", "long" * 200),
        ], start=1):
            plaintext = json.dumps({"uri": uri, "username": usr, "password": pwd,
                                    "name": uri.split("//")[1]})
            # item payload: AES-CBC + HMAC, iv||ct||mac, version 2
            from vault import encrypt_aes256
            items.append({"id": i, "type": 1, "deleted": False,
                          "data_cipher": encrypt_aes256(enc, mac, plaintext)})

        vault_payload = json.dumps({"items": items, "v": 1}).encode()
        sync_key = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600000)
        nonce = secrets.token_bytes(12)
        blob = nonce + AESGCM(sync_key).encrypt(nonce, vault_payload, None)
        b64 = base64.b64encode(blob).decode()

        st, body = req("/api/vault", "PUT",
                       {"vault": b64, "version": 1}, token)
        check("vault push accepted", st == 200, (st, body))

        # log in again, as a fresh client would
        st, body = req("/api/login", "POST",
                       {"username": user, "password_hash": pw_hash(pw, user)})
        check("login returns 200", st == 200, st)
        check("login returns the salt (was missing before)",
              bool(body.get("salt")), body)
        token2 = body.get("token")

        st, body = req("/api/vault", token=token2)
        check("vault fetch ok", st == 200)
        got = body.get("vault")
        check("vault blob present", bool(got))

        # decrypt exactly as the extension does
        raw = base64.b64decode(got)
        pt = AESGCM(sync_key).decrypt(raw[:12], raw[12:], None)
        vault = json.loads(pt)
        check("vault decrypts", len(vault.get("items", [])) == 3, len(vault.get("items", [])))

        from vault import decrypt_aes256
        decrypted = [json.loads(decrypt_aes256(enc, mac, it["data_cipher"]))
                     for it in vault["items"]]
        check("all 3 items decrypt", len(decrypted) == 3)
        check("unicode item intact", decrypted[1]["password"] == "pässwörd-☕",
              decrypted[1]["password"][:20])
        check("large item intact", decrypted[2]["password"] == "long" * 200)

        # wrong password must fail
        st, body = req("/api/login", "POST",
                       {"username": user, "password_hash": pw_hash("wrong", user)})
        check("wrong password rejected", st == 401, st)

        # unknown user looks the same as wrong password
        st2, _ = req("/api/login", "POST",
                     {"username": "ghost_user", "password_hash": pw_hash("x", "ghost_user")})
        check("unknown user gives the same 401", st2 == 401, st2)

        # auth required
        st, _ = req("/api/vault")
        check("vault needs auth", st == 401, st)

        # re-registering is refused
        st, _ = req("/api/register", "POST",
                    {"username": user, "password_hash": pw_hash(pw, user)})
        check("duplicate username refused", st == 409, st)

        # garbage vault rejected
        st, _ = req("/api/vault", "PUT", {"vault": "zzzz", "version": 1}, token2)
        check("non-hex vault rejected", st == 400, st)

        return 0 if all(ok for _, ok in results) else 1
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
        for p in (DB, DB + "-wal", DB + "-shm"):
            if os.path.exists(p):
                os.remove(p)


if __name__ == "__main__":
    rc = main()
    passed = sum(1 for _, ok in results if ok)
    print(f"\n{passed} passed, {len(results) - passed} failed")
    sys.exit(rc)
