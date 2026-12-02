"""
SecureVault Sync Server
Flask REST API that stores only encrypted blobs.
"""

import os
import time
import secrets
import hashlib
import sqlite3
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)
DB_PATH = "data/sync_server.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL")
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
    """)
    return conn


def hash_verifier(master_password_hash: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", master_password_hash.encode(), salt, 1)


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "time": time.time()})


@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    username = (data.get("username") or "").strip().lower()
    pw_hash = data.get("password_hash")
    if not username or not pw_hash:
        return jsonify({"error": "username and password_hash required"}), 400
    if len(username) < 3:
        return jsonify({"error": "username too short"}), 400
    db = get_db()
    try:
        if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            return jsonify({"error": "username taken"}), 409
        salt = secrets.token_bytes(32)
        verifier = hash_verifier(pw_hash, salt)
        db.execute("INSERT INTO users(username, salt, verifier, updated_at) VALUES (?,?,?,?)",
                   (username, salt, verifier, time.time()))
        db.commit()
        uid = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()[0]
        token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions(token, user_id, created_at) VALUES (?,?,?)",
                   (token, uid, time.time()))
        db.commit()
        return jsonify({"token": token, "user_id": uid})
    finally:
        db.close()


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = (data.get("username") or "").strip().lower()
    pw_hash = data.get("password_hash")
    if not username or not pw_hash:
        return jsonify({"error": "missing credentials"}), 400
    db = get_db()
    try:
        row = db.execute("SELECT id, salt, verifier FROM users WHERE username=?",
                         (username,)).fetchone()
        if not row:
            return jsonify({"error": "invalid credentials"}), 401
        uid, salt, stored_verifier = row
        computed = hash_verifier(pw_hash, salt)
        if computed != stored_verifier:
            return jsonify({"error": "invalid credentials"}), 401
        token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions(token, user_id, created_at) VALUES (?,?,?)",
                   (token, uid, time.time()))
        db.commit()
        return jsonify({"token": token, "user_id": uid})
    finally:
        db.close()


def auth_user(req):
    token = req.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token: return None
    db = get_db()
    try:
        row = db.execute("SELECT user_id FROM sessions WHERE token=?", (token,)).fetchone()
        return row[0] if row else None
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
    data = request.get_json() or {}
    client_version = data.get("version", 0)
    vault_b64 = data.get("vault")
    if not vault_b64:
        return jsonify({"error": "vault required"}), 400
    import base64
    vault_bytes = base64.b64decode(vault_b64)
    db = get_db()
    try:
        current = db.execute("SELECT vault_version FROM users WHERE id=?", (uid,)).fetchone()[0]
        if client_version < current:
            return jsonify({"error": "conflict", "server_version": current}), 409
        new_version = current + 1
        db.execute("UPDATE users SET encrypted_vault=?, vault_version=?, updated_at=? WHERE id=?",
                   (vault_bytes, new_version, time.time(), uid))
        db.commit()
        return jsonify({"version": new_version, "updated_at": time.time()})
    finally:
        db.close()


if __name__ == "__main__":
    os.makedirs("data", exist_ok=True)
    app.run(host="0.0.0.0", port=5000, debug=True)
