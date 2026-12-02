#!/usr/bin/env python3
"""Cross-language crypto test — Python side.

Verifies vault.py's crypto against a known-good JS/webcrypto payload, so the
desktop vault, Chrome extension and Android app all speak one format.

Run: python shared/test_crypto.py
"""
import base64
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import vault as V  # noqa: E402

PASSWORD = "correct horse battery staple"
SALT = b"A" * 32

# Expected keys, independently computed with hashlib.pbkdf2_hmac and confirmed
# identical in shared/crypto.js.
EXPECT_ENC = "bc314eee2cfd5265"
EXPECT_MAC = "359d1cbfbfdb17a2"

# Payload produced by shared/crypto.js encryptPayload with a fixed 0..15 IV.
JS_PAYLOAD = ("2.AAECAwQFBgcICQoLDA0ODw==.Mv/1PbqPrSBTKqIKl2ybkg=="
              ".jx7fkplegd2kTNip9nQfRpa+ZCyBPALR9yc6CAYXgEo=")

results = []


def check(name, cond, extra=""):
    results.append((name, bool(cond)))
    print(("  PASS  " if cond else "  FAIL  ") + name + ("" if cond else "  " + str(extra)))


enc, mac = V.derive_keys(PASSWORD, SALT)
check("enc key matches spec", enc[:8].hex() == EXPECT_ENC, enc[:8].hex())
check("mac key matches spec", mac[:8].hex() == EXPECT_MAC, mac[:8].hex())
check("enc/mac differ", enc != mac)
check("enc is 32 bytes", len(enc) == 32)
check("mac is 32 bytes", len(mac) == 32)

# JS -> Python
try:
    pt = V.decrypt_aes256(enc, mac, JS_PAYLOAD)
    check("JS -> Python decrypt", pt == "hello secret", repr(pt))
except Exception as e:
    check("JS -> Python decrypt", False, "%s: %s" % (type(e).__name__, e))

# Python -> Python round trip, incl. unicode and large payloads
for label, text in [("ascii", "hello secret"), ("empty", ""),
                    ("unicode", "café ☕ 日本語 🔐"), ("large", "x" * 10000)]:
    payload = V.encrypt_aes256(enc, mac, text)
    check("round-trip " + label, V.decrypt_aes256(enc, mac, payload) == text)
    check("format " + label, payload.startswith("2.") and len(payload.split(".")) == 4)

# Tamper detection
payload = V.encrypt_aes256(enc, mac, "tamper me")
parts = payload.split(".")
ct = bytearray(base64.b64decode(parts[2]))
ct[0] ^= 0xFF
tampered = "2.%s.%s.%s" % (parts[1], base64.b64encode(bytes(ct)).decode(), parts[3])
try:
    V.decrypt_aes256(enc, mac, tampered)
    check("tampered ciphertext rejected", False)
except V.CryptoError:
    check("tampered ciphertext rejected", True)

# Wrong password
wrong_enc, wrong_mac = V.derive_keys("wrong password", SALT)
try:
    V.decrypt_aes256(wrong_enc, wrong_mac, payload)
    check("wrong password rejected", False)
except V.CryptoError:
    check("wrong password rejected", True)

passed = sum(1 for _, ok in results if ok)
failed = len(results) - passed
print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
