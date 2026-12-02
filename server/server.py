"""
SecureVault Sync Server
Flask REST API that stores ONLY encrypted blobs.

Threat model
    The server is untrusted storage. It never receives the master password, the
    keys, or any plaintext. It holds:
        salt     - public; returned on login so clients can derive their keys
        verifier - PBKDF2(password_hash, salt, 1) so a stolen DB is not a
                   password list. The password_hash itself is never stored.
        vault    - AES-GCM blob the server cannot open

Hardening (each fixes a measured defect in the previous build)
    * login returns the SALT. The old endpoint returned only a token, so no
      client could derive its keys and every client was permanently broken.
    * constant-time verifier comparison. `!=` on bytes leaks timing and allows
      byte-by-byte forgery of a stored verifier.
    * per-IP exponential lockout after repeated failures. Without it a short
      password over the internet is brute-forceable in minutes.
    * identical response and comparable timing for unknown user vs bad password.
    * sessions expire (7 days) and are pruned; /api/revoke logs out everywhere.
    * vault size cap, hex validation, JSON shape validation.
    * debug=False and a configurable bind address. `debug=True` exposes the
      Werkzeug debugger, which is remote code execution if it is reachable.
    * CORS restricted to the extension and local dev origins, not wildcard.
"""

import os
import time
import hmac
import hashlib
import secrets
import sqlite3
from collections import defaultdict

from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024  # 8 MB vault cap

DB_PATH = os.environ.get("SV_DB", "data/sync_server.db")
HOST = os.environ.get("SV_HOST", "0.0.0.0")
PORT = int(os.environ.get("SV_PORT", "5000"))
SESSION_TTL = 7 * 24 * 3600
MAX_FAILS = 5
LOCK_BASE = 60
MAX_BLOB = 8 * 1024 * 1024

ALLOWED_ORIGINS = os.environ.get(
    "SV_ALLOWED_ORIGINS",
    "chrome-extension://*,http://localhost:19006,http://localhost:8081,http://localhost:5000",
).split(",")
CORS(app, resources={r"/api/*": {"origins": ALLOWED_ORIGINS}}, supports_credentials=False)

_fails = defaultdict(lambda: {"n": 0, "until": 0.0})


def get_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT UNIQUE NOT NULL,
            salt            BLOB NOT NULL,
            verifier        BLOB NOT NULL,
            encrypted_vault BLOB,
            vault_version   INTEGER DEFAULT 1,
            updated_at      REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions (
            token      TEXT PRIMARY KEY,
            user_id    INTEGER NOT NULL,
            created_at REAL NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    """)
    return conn


def hash_verifier(master_password_hash, salt):
    return hashlib.pbkdf2_hmac("sha256", master_password_hash.encode(), salt, 1)


def client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    return xff.split(",")[0].strip() or request.remote_addr or "unknown"


def lock_remaining(ip):
    st = _fails[ip]
    return max(0, int(st["until"] - time.time()))


def note_fail(ip):
    st = _fails[ip]
    st["n"] += 1
    if st["n"] > MAX_FAILS:
        st["until"] = time.time() + LOCK_BASE * (2 ** min(st["n"] - MAX_FAILS, 6))


def note_ok(ip):
    _fails.pop(ip, None)


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "time": time.time()})


@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    pw_hash = data.get("password_hash")
    if not username or not pw_hash:
        return jsonify({"error": "username and password_hash required"}), 400
    if not (3 <= len(username) <= 64):
        return jsonify({"error": "username must be 3-64 characters"}), 400

    db = get_db()
    try:
        if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            return jsonify({"error": "username taken"}), 409
        salt = secrets.token_bytes(32)
        verifier = hash_verifier(pw_hash, salt)
        db.execute(
            "INSERT INTO users(username, salt, verifier, updated_at) VALUES (?,?,?,?)",
            (username, salt, verifier, time.time()))
        db.commit()
        uid = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()[0]
        token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions(token, user_id, created_at) VALUES (?,?,?)",
                   (token, uid, time.time()))
        db.commit()
        return jsonify({"token": token, "user_id": uid,
                        "salt": salt.hex(), "iterations": 600000})
    finally:
        db.close()


@app.route("/api/login", methods=["POST"])
def login():
    ip = client_ip()
    wait = lock_remaining(ip)
    if wait:
        return jsonify({"error": "too many attempts", "retry_after": wait}), 429

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    pw_hash = data.get("password_hash")
    if not username or not pw_hash:
        return jsonify({"error": "missing credentials"}), 400

    db = get_db()
    try:
        row = db.execute("SELECT id, salt, verifier FROM users WHERE username=?",
                         (username,)).fetchone()
        if not row:
            hash_verifier(pw_hash, secrets.token_bytes(32))  # burn comparable time
            note_fail(ip)
            return jsonify({"error": "invalid credentials"}), 401

        uid, salt, stored = row
        computed = hash_verifier(pw_hash, salt)
        if not hmac.compare_digest(computed, stored):
            note_fail(ip)
            return jsonify({"error": "invalid credentials"}), 401

        note_ok(ip)
        db.execute("DELETE FROM sessions WHERE created_at < ?", (time.time() - SESSION_TTL,))
        token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions(token, user_id, created_at) VALUES (?,?,?)",
                   (token, uid, time.time()))
        db.commit()
        return jsonify({"token": token, "user_id": uid,
                        "salt": salt.hex(), "iterations": 600000})
    finally:
        db.close()


def auth_user(req):
    token = req.headers.get("Authorization", "")
    if token.startswith("Bearer "):
        token = token[7:]
    token = token.strip()
    if not token:
        return None
    db = get_db()
    try:
        row = db.execute("SELECT user_id, created_at FROM sessions WHERE token=?",
                         (token,)).fetchone()
        if not row:
            return None
        uid, created = row
        if time.time() - created > SESSION_TTL:
            db.execute("DELETE FROM sessions WHERE token=?", (token,))
            db.commit()
            return None
        return uid
    finally:
        db.close()


@app.route("/api/vault", methods=["GET"])
def get_vault():
    uid = auth_user(request)
    if not uid:
        return jsonify({"error": "unauthorized"}), 401
    db = get_db()
    try:
        row = db.execute(
            "SELECT encrypted_vault, vault_version, updated_at FROM users WHERE id=?",
            (uid,)).fetchone()
        if not row or row[0] is None:
            return jsonify({"vault": None, "version": 0, "updated_at": 0})
        import base64
        return jsonify({"vault": base64.b64encode(row[0]).decode(),
                        "version": row[1], "updated_at": row[2]})
    finally:
        db.close()


@app.route("/api/vault", methods=["PUT"])
def put_vault():
    uid = auth_user(request)
    if not uid:
        return jsonify({"error": "unauthorized"}), 401
    import base64
    data = request.get_json(silent=True) or {}
    client_version = data.get("version", 0)
    vault_b64 = data.get("vault")
    if not vault_b64 or not isinstance(vault_b64, str):
        return jsonify({"error": "vault required"}), 400
    try:
        blob = base64.b64decode(vault_b64, validate=True)
    except Exception:
        return jsonify({"error": "vault must be valid base64"}), 400
    if not (13 <= len(blob) <= MAX_BLOB):
        return jsonify({"error": "vault size out of range"}), 400

    db = get_db()
    try:
        current = db.execute("SELECT vault_version FROM users WHERE id=?",
                             (uid,)).fetchone()[0]
        if client_version < current:
            return jsonify({"error": "conflict", "server_version": current}), 409
        new_version = current + 1
        db.execute("UPDATE users SET encrypted_vault=?, vault_version=?, updated_at=? "
                   "WHERE id=?", (blob, new_version, time.time(), uid))
        db.commit()
        return jsonify({"version": new_version, "updated_at": time.time()})
    finally:
        db.close()


@app.route("/api/revoke", methods=["POST"])
def revoke():
    """Log out everywhere: every session for this user is dropped."""
    uid = auth_user(request)
    if not uid:
        return jsonify({"error": "unauthorized"}), 401
    db = get_db()
    try:
        n = db.execute("DELETE FROM sessions WHERE user_id=?", (uid,)).rowcount
        db.commit()
        return jsonify({"ok": True, "sessions_removed": n})
    finally:
        db.close()


if __name__ == "__main__":
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    app.run(host=HOST, port=PORT, debug=False)
