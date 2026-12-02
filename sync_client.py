"""
Sync client — encrypts the entire vault into a single blob and
uploads/downloads it to the sync server.
"""

import os
import json
import time
import base64
import secrets
import requests
import hashlib
from typing import Optional, Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_SERVER = "http://localhost:5000"


class SyncClient:
    def __init__(self, db, enc_key: bytes, mac_key: bytes,
                 server_url: str = DEFAULT_SERVER):
        self.db = db
        self.enc_key = enc_key
        self.mac_key = mac_key
        self.server_url = server_url.rstrip("/")
        self.token: Optional[str] = None
        self.username: Optional[str] = None

    def _pw_hash(self, master_password: str, salt: bytes) -> str:
        return base64.b64encode(
            hashlib.pbkdf2_hmac("sha256", master_password.encode(), salt, 600_000)
        ).decode()

    def register(self, username: str, master_password: str) -> dict:
        username = username.strip().lower()
        salt, _, _ = self.db.get_setup()
        pw_hash = self._pw_hash(master_password, salt)
        r = requests.post(f"{self.server_url}/api/register", json={
            "username": username, "password_hash": pw_hash,
        }, timeout=10)
        if r.status_code != 200:
            raise RuntimeError(r.json().get("error", "register failed"))
        data = r.json()
        self.token = data["token"]; self.username = username
        self._save_config(); return data

    def login(self, username: str, master_password: str) -> dict:
        username = username.strip().lower()
        salt, _, _ = self.db.get_setup()
        pw_hash = self._pw_hash(master_password, salt)
        r = requests.post(f"{self.server_url}/api/login", json={
            "username": username, "password_hash": pw_hash,
        }, timeout=10)
        if r.status_code != 200:
            raise RuntimeError(r.json().get("error", "login failed"))
        data = r.json()
        self.token = data["token"]; self.username = username
        self._save_config(); return data

    def _save_config(self):
        self.db.set_setting("sync_server", self.server_url)
        self.db.set_setting("sync_user", self.username)
        self.db.set_setting("sync_token", self.token)

    def load_config(self):
        self.server_url = self.db.get_setting("sync_server", DEFAULT_SERVER)
        self.username = self.db.get_setting("sync_user")
        self.token = self.db.get_setting("sync_token")
        return bool(self.token)

    def _headers(self):
        return {"Authorization": f"Bearer {self.token}"}

    def _export_vault(self) -> dict:
        folders = [{"id": fid, "name_cipher": name_c}
                   for fid, name_c in self.db.list_folders()]
        items = [{"id": iid, "folder_id": fid, "type": t, "favorite": fav,
                  "deleted": del_, "data_cipher": data_c, "updated_at": upd}
                 for iid, fid, t, fav, del_, data_c, upd in
                 self.db.list_items(include_deleted=True)]
        history = [{"id": hid, "item_id": iid, "pw_cipher": pw_c, "used_at": used}
                   for hid, iid, pw_c, used in self.db.conn.execute(
                       "SELECT id, item_id, pw_cipher, used_at FROM password_history").fetchall()]
        return {"schema_version": 1, "exported_at": time.time(),
                "folders": folders, "items": items, "history": history}

    def _import_vault(self, data: dict, merge: bool = True):
        if not merge:
            self.db.conn.execute("DELETE FROM password_history")
            self.db.conn.execute("DELETE FROM items")
            self.db.conn.execute("DELETE FROM folders")
            self.db.conn.commit()
        folder_map = {}
        for f in data.get("folders", []):
            if merge:
                existing = self.db.conn.execute(
                    "SELECT id FROM folders WHERE name_cipher=?", (f["name_cipher"],)).fetchone()
                if existing:
                    folder_map[f["id"]] = existing[0]; continue
            new_id = self.db.conn.execute(
                "INSERT INTO folders(name_cipher, created_at) VALUES (?, ?)",
                (f["name_cipher"], time.time())).lastrowid
            folder_map[f["id"]] = new_id
        for it in data.get("items", []):
            new_fid = folder_map.get(it["folder_id"])
            if merge:
                existing = self.db.conn.execute(
                    "SELECT id, updated_at FROM items WHERE data_cipher=?",
                    (it["data_cipher"],)).fetchone()
                if existing:
                    if it["updated_at"] > existing[1]:
                        self.db.conn.execute(
                            "UPDATE items SET folder_id=?, type=?, favorite=?, deleted=?, "
                            "data_cipher=?, updated_at=? WHERE id=?",
                            (new_fid, it["type"], it["favorite"], it["deleted"],
                             it["data_cipher"], it["updated_at"], existing[0]))
                    continue
            self.db.conn.execute(
                "INSERT INTO items(folder_id, type, favorite, deleted, data_cipher, "
                "created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                (new_fid, it["type"], it["favorite"], it["deleted"],
                 it["data_cipher"], it["updated_at"], it["updated_at"]))
        for h in data.get("history", []):
            self.db.conn.execute(
                "INSERT OR IGNORE INTO password_history(id, item_id, pw_cipher, used_at) "
                "VALUES (?,?,?,?)", (h["id"], h["item_id"], h["pw_cipher"], h["used_at"]))
        self.db.conn.commit()

    def push(self, master_password: str) -> dict:
        vault = self._export_vault()
        payload = json.dumps(vault).encode()
        salt, iters, _ = self.db.get_setup()
        sync_key = hashlib.pbkdf2_hmac("sha256", master_password.encode(), salt, iters)
        nonce = secrets.token_bytes(12)
        aesgcm = AESGCM(sync_key)
        ct = aesgcm.encrypt(nonce, payload, None)
        blob = nonce + ct
        b64 = base64.b64encode(blob).decode()
        r = requests.get(f"{self.server_url}/api/vault",
                         headers=self._headers(), timeout=10)
        if r.status_code != 200:
            raise RuntimeError("cannot fetch current version")
        server_version = r.json().get("version", 0)
        r = requests.put(f"{self.server_url}/api/vault", headers=self._headers(),
                         json={"vault": b64, "version": server_version}, timeout=30)
        if r.status_code != 200:
            raise RuntimeError(r.json().get("error", "push failed"))
        return r.json()

    def pull(self, master_password: str, merge: bool = True) -> dict:
        r = requests.get(f"{self.server_url}/api/vault",
                         headers=self._headers(), timeout=10)
        if r.status_code != 200:
            raise RuntimeError("cannot fetch vault")
        data = r.json()
        if not data.get("vault"):
            return {"status": "empty"}
        blob = base64.b64decode(data["vault"])
        nonce, ct = blob[:12], blob[12:]
        salt, iters, _ = self.db.get_setup()
        sync_key = hashlib.pbkdf2_hmac("sha256", master_password.encode(), salt, iters)
        aesgcm = AESGCM(sync_key)
        try:
            payload = aesgcm.decrypt(nonce, ct, None)
        except Exception:
            raise RuntimeError("decryption failed")
        vault = json.loads(payload)
        self._import_vault(vault, merge=merge)
        return {"status": "ok", "items": len(vault.get("items", []))}
