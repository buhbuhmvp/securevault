"""
SecureVault — Desktop password manager (PyQt5)
"""

import sys
import os
import json
import time
import csv
import secrets
import hashlib
import base64
import sqlite3
import webbrowser
import datetime
from typing import Optional, Dict, Any, List, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.backends import default_backend

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QTableWidget, QTableWidgetItem, QLineEdit, QLabel,
    QDialog, QFormLayout, QMessageBox, QHeaderView, QInputDialog,
    QAbstractItemView, QTreeWidget, QTreeWidgetItem, QSplitter,
    QStackedWidget, QTextEdit, QComboBox, QSpinBox, QCheckBox,
    QGroupBox, QFrame, QMenu, QAction, QFileDialog, QStyle,
    QProgressBar, QSystemTrayIcon, QToolButton, QScrollArea,
    QSizePolicy, QTabWidget, QGridLayout
)
from PyQt5.QtCore import Qt, QTimer, QMimeData, pyqtSignal
from PyQt5.QtGui import QFont, QIcon, QPalette, QColor

from gc_qt_theme import apply_theme  # gc-theme
try:
    import pyotp
    HAS_OTP = True
except ImportError:
    HAS_OTP = False

from sync_client import SyncClient


# ============================================================================
# Configuration
# ============================================================================
VAULT_FILE = "vault.db"
KDF_ITERATIONS = 600_000
AES_KEY_BYTES = 32
MAC_KEY_BYTES = 32
IV_BYTES = 16
SALT_BYTES = 32
CLIPBOARD_CLEAR_SECONDS = 20
AUTO_LOCK_MINUTES = 15
MASTER_CHECK = "securevault_v1"


# ============================================================================
# Crypto: AES-256-CBC + HMAC-SHA256
# ============================================================================
class CryptoError(Exception):
    pass


def derive_keys(master_password: str, salt: bytes, iterations: int = KDF_ITERATIONS) -> Tuple[bytes, bytes]:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=64, salt=salt,
                     iterations=iterations, backend=default_backend())
    master_key = kdf.derive(master_password.encode("utf-8"))
    enc_kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=master_key,
                         iterations=1, backend=default_backend())
    enc_key = enc_kdf.derive(b"enc")
    mac_kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=master_key,
                         iterations=1, backend=default_backend())
    mac_key = mac_kdf.derive(b"mac")
    return enc_key, mac_key


def encrypt_aes256(enc_key: bytes, mac_key: bytes, plaintext: str) -> str:
    iv = secrets.token_bytes(IV_BYTES)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    ct = enc.update(padded) + enc.finalize()
    h = HMAC(mac_key, hashes.SHA256(), backend=default_backend())
    h.update(iv + ct)
    mac = h.finalize()
    return "2." + base64.b64encode(iv).decode() + "." + \
           base64.b64encode(ct).decode() + "." + base64.b64encode(mac).decode()


def decrypt_aes256(enc_key: bytes, mac_key: bytes, payload: str) -> str:
    if not payload: return ""
    parts = payload.split(".")
    if len(parts) != 4 or parts[0] != "2":
        raise CryptoError("Invalid ciphertext format")
    iv = base64.b64decode(parts[1])
    ct = base64.b64decode(parts[2])
    mac = base64.b64decode(parts[3])
    h = HMAC(mac_key, hashes.SHA256(), backend=default_backend())
    h.update(iv + ct)
    try:
        h.verify(mac)
    except Exception:
        raise CryptoError("MAC verification failed")
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv), backend=default_backend())
    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    pt = unpadder.update(padded) + unpadder.finalize()
    return pt.decode("utf-8")


# ============================================================================
# Database
# ============================================================================
class VaultDB:
    def __init__(self, path: str = VAULT_FILE):
        self.path = path
        self.conn = sqlite3.connect(self.path)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self._init()

    def _init(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY, value BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS folders (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name_cipher TEXT NOT NULL, created_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS items (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                folder_id   INTEGER, type        INTEGER NOT NULL,
                favorite    INTEGER NOT NULL DEFAULT 0,
                deleted     INTEGER NOT NULL DEFAULT 0,
                data_cipher TEXT NOT NULL,
                created_at  REAL NOT NULL, updated_at  REAL NOT NULL,
                FOREIGN KEY(folder_id) REFERENCES folders(id) ON DELETE SET NULL);
            CREATE TABLE IF NOT EXISTS password_history (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                item_id    INTEGER NOT NULL, pw_cipher  TEXT NOT NULL,
                used_at    REAL NOT NULL,
                FOREIGN KEY(item_id) REFERENCES items(id) ON DELETE CASCADE);
            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        self.conn.commit()

    def is_initialized(self) -> bool:
        return self.conn.execute("SELECT 1 FROM meta WHERE key='salt'").fetchone() is not None

    def store_setup(self, salt: bytes, iterations: int, check_cipher: str):
        for k, v in [("salt", salt), ("iterations", str(iterations).encode()),
                     ("check", check_cipher.encode())]:
            self.conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES (?,?)", (k, v))
        self.conn.commit()

    def get_setup(self):
        row = lambda k: self.conn.execute("SELECT value FROM meta WHERE key=?", (k,)).fetchone()[0]
        return row("salt"), int(row("iterations")), row("check").decode()

    def add_folder(self, name_cipher: str) -> int:
        cur = self.conn.execute("INSERT INTO folders(name_cipher, created_at) VALUES (?, ?)",
                                (name_cipher, time.time()))
        self.conn.commit()
        return cur.lastrowid

    def list_folders(self) -> List[Tuple[int, str]]:
        return self.conn.execute("SELECT id, name_cipher FROM folders").fetchall()

    def delete_folder(self, fid: int):
        self.conn.execute("UPDATE items SET folder_id=NULL WHERE folder_id=?", (fid,))
        self.conn.execute("DELETE FROM folders WHERE id=?", (fid,))
        self.conn.commit()

    def add_item(self, folder_id, type_id, favorite, data_cipher) -> int:
        now = time.time()
        cur = self.conn.execute(
            "INSERT INTO items(folder_id,type,favorite,data_cipher,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)", (folder_id, type_id, favorite, data_cipher, now, now))
        self.conn.commit()
        return cur.lastrowid

    def update_item(self, iid, folder_id, type_id, favorite, data_cipher):
        self.conn.execute(
            "UPDATE items SET folder_id=?, type=?, favorite=?, data_cipher=?, updated_at=? "
            "WHERE id=?", (folder_id, type_id, favorite, data_cipher, time.time(), iid))
        self.conn.commit()

    def soft_delete(self, iid):
        self.conn.execute("UPDATE items SET deleted=1 WHERE id=?", (iid,))
        self.conn.commit()

    def hard_delete(self, iid):
        self.conn.execute("DELETE FROM items WHERE id=?", (iid,))
        self.conn.commit()

    def restore(self, iid):
        self.conn.execute("UPDATE items SET deleted=0 WHERE id=?", (iid,))
        self.conn.commit()

    def list_items(self, include_deleted=False):
        if include_deleted:
            return self.conn.execute(
                "SELECT id, folder_id, type, favorite, deleted, data_cipher, updated_at "
                "FROM items ORDER BY updated_at DESC").fetchall()
        return self.conn.execute(
            "SELECT id, folder_id, type, favorite, deleted, data_cipher, updated_at "
            "FROM items WHERE deleted=0 ORDER BY updated_at DESC").fetchall()

    def get_item(self, iid):
        return self.conn.execute(
            "SELECT id, folder_id, type, favorite, deleted, data_cipher FROM items WHERE id=?",
            (iid,)).fetchone()

    def push_pw_history(self, iid, pw_cipher):
        self.conn.execute("INSERT INTO password_history(item_id, pw_cipher, used_at) VALUES (?,?,?)",
                          (iid, pw_cipher, time.time()))
        self.conn.execute("""
            DELETE FROM password_history WHERE item_id=? AND id NOT IN (
                SELECT id FROM password_history WHERE item_id=?
                ORDER BY used_at DESC LIMIT 10)
        """, (iid, iid))
        self.conn.commit()

    def get_pw_history(self, iid) -> List[Tuple[int, str, float]]:
        return self.conn.execute(
            "SELECT id, pw_cipher, used_at FROM password_history "
            "WHERE item_id=? ORDER BY used_at DESC", (iid,)).fetchall()

    def get_setting(self, key, default=None):
        row = self.conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_setting(self, key, value):
        self.conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES (?,?)",
                          (key, str(value)))
        self.conn.commit()


# ============================================================================
# Item types
# ============================================================================
TYPE_LOGIN = 1
TYPE_NOTE = 2
TYPE_CARD = 3
TYPE_IDENTITY = 4
TYPE_NAMES = {TYPE_LOGIN: "Login", TYPE_NOTE: "Secure Note",
              TYPE_CARD: "Card", TYPE_IDENTITY: "Identity"}


def empty_login():
    return {"uri": "", "username": "", "password": "", "totp": "", "notes": ""}
def empty_note():
    return {"notes": ""}
def empty_card():
    return {"cardholder": "", "number": "", "brand": "", "exp_month": "",
            "exp_year": "", "code": "", "notes": ""}
def empty_identity():
    return {"title": "", "first": "", "middle": "", "last": "",
            "username": "", "company": "", "email": "", "phone": "",
            "address1": "", "address2": "", "city": "", "state": "",
            "postal": "", "country": "", "ssn": "", "passport": "", "notes": ""}


def password_strength(pw: str) -> Tuple[int, str]:
    if not pw: return 0, "Empty"
    score = 0
    if len(pw) >= 8: score += 1
    if len(pw) >= 12: score += 1
    if len(pw) >= 16: score += 1
    classes = sum([any(c.islower() for c in pw), any(c.isupper() for c in pw),
                   any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)])
    score += min(classes, 2)
    score = min(score, 4)
    return score, ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"][score]


# ============================================================================
# Dialogs
# ============================================================================
class MasterPasswordDialog(QDialog):
    def __init__(self, mode="unlock", parent=None):
        super().__init__(parent)
        self.mode = mode
        self.setWindowTitle("Create Vault" if mode == "create" else "Unlock Vault")
        self.setModal(True)
        self.setMinimumWidth(420)
        layout = QVBoxLayout(self)
        if mode == "create":
            layout.addWidget(QLabel("<b>Create a strong master password.</b>"))
            self.pw1 = QLineEdit(); self.pw1.setEchoMode(QLineEdit.Password)
            self.pw2 = QLineEdit(); self.pw2.setEchoMode(QLineEdit.Password)
            layout.addWidget(QLabel("Master password:")); layout.addWidget(self.pw1)
            layout.addWidget(QLabel("Confirm:")); layout.addWidget(self.pw2)
            self.strength = QProgressBar(); self.strength.setMaximum(4)
            layout.addWidget(self.strength)
            self.pw1.textChanged.connect(lambda t: self.strength.setValue(password_strength(t)[0]))
            btn = QPushButton("Create Vault"); btn.clicked.connect(self._on_create)
        else:
            layout.addWidget(QLabel("<b>Enter your master password to unlock.</b>"))
            self.pw1 = QLineEdit(); self.pw1.setEchoMode(QLineEdit.Password)
            layout.addWidget(self.pw1)
            btn = QPushButton("Unlock"); btn.clicked.connect(self._on_unlock)
            self.pw1.returnPressed.connect(self._on_unlock)
        layout.addWidget(btn)
        self.password = None

    def _on_create(self):
        p1, p2 = self.pw1.text(), self.pw2.text()
        if len(p1) < 12:
            QMessageBox.warning(self, "Too short", "Master password should be at least 12 characters.")
            return
        if p1 != p2:
            QMessageBox.warning(self, "Mismatch", "Passwords do not match.")
            return
        self.password = p1; self.accept()

    def _on_unlock(self):
        if not self.pw1.text(): return
        self.password = self.pw1.text(); self.accept()


class VerifyMasterDialog(QDialog):
    def __init__(self, parent, enc_key, mac_key, check_cipher):
        super().__init__(parent)
        self.enc_key, self.mac_key, self.check_cipher = enc_key, mac_key, check_cipher
        self.setWindowTitle("Confirm Master Password")
        self.setModal(True)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Enter your master password to continue:"))
        self.pw = QLineEdit(); self.pw.setEchoMode(QLineEdit.Password)
        layout.addWidget(self.pw)
        btn = QPushButton("Confirm"); btn.clicked.connect(self._check)
        layout.addWidget(btn)
        self.pw.returnPressed.connect(self._check)
        self.ok = False

    def _check(self):
        try:
            if decrypt_aes256(self.enc_key, self.mac_key, self.check_cipher) == MASTER_CHECK:
                self.ok = True; self.accept()
            else:
                raise Exception
        except Exception:
            QMessageBox.warning(self, "Incorrect", "Master password is incorrect.")


class GeneratorDialog(QDialog):
    def __init__(self, parent, history: List[str] = None):
        super().__init__(parent)
        self.setWindowTitle("Password Generator")
        self.setModal(True)
        self.setMinimumWidth(460)
        self.history = history or []
        layout = QVBoxLayout(self)
        self.output = QLineEdit(); self.output.setReadOnly(True)
        self.output.setFont(QFont("Consolas", 12))
        layout.addWidget(self.output)
        self.strength_bar = QProgressBar(); self.strength_bar.setMaximum(4)
        layout.addWidget(self.strength_bar)
        opts = QGroupBox("Options")
        form = QFormLayout(opts)
        self.length = QSpinBox(); self.length.setRange(4, 128); self.length.setValue(20)
        form.addRow("Length:", self.length)
        self.upper = QCheckBox("A-Z"); self.upper.setChecked(True)
        self.lower = QCheckBox("a-z"); self.lower.setChecked(True)
        self.digits = QCheckBox("0-9"); self.digits.setChecked(True)
        self.symbols = QCheckBox("!@#$..."); self.symbols.setChecked(True)
        row = QHBoxLayout()
        for w in (self.upper, self.lower, self.digits, self.symbols):
            row.addWidget(w); w.stateChanged.connect(self.regenerate)
        form.addRow("Character sets:", row)
        self.ambiguous = QCheckBox("Avoid ambiguous (O0l1I)")
        self.ambiguous.setChecked(True)
        form.addRow("", self.ambiguous)
        self.ambiguous.stateChanged.connect(self.regenerate)
        self.length.valueChanged.connect(self.regenerate)
        layout.addWidget(opts)
        btns = QHBoxLayout()
        regen = QPushButton("Regenerate"); regen.clicked.connect(self.regenerate)
        copy = QPushButton("Copy"); copy.clicked.connect(self._copy)
        use = QPushButton("Use Password"); use.clicked.connect(self.accept)
        btns.addWidget(regen); btns.addWidget(copy); btns.addWidget(use)
        layout.addLayout(btns)
        self.regenerate()

    def regenerate(self):
        chars = ""
        if self.upper.isChecked(): chars += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        if self.lower.isChecked(): chars += "abcdefghijklmnopqrstuvwxyz"
        if self.digits.isChecked(): chars += "0123456789"
        if self.symbols.isChecked(): chars += "!@#$%^&*()-_=+[]{};:,.<>?/"
        if self.ambiguous.isChecked():
            chars = "".join(c for c in chars if c not in "O0l1I|`'\"\\")
        if not chars: chars = "abcdefghijklmnopqrstuvwxyz"
        n = self.length.value()
        pw_chars = []
        if self.upper.isChecked(): pw_chars.append(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
        if self.lower.isChecked(): pw_chars.append(secrets.choice("abcdefghijklmnopqrstuvwxyz"))
        if self.digits.isChecked(): pw_chars.append(secrets.choice("0123456789"))
        if self.symbols.isChecked(): pw_chars.append(secrets.choice("!@#$%^&*()-_=+[]{};:,.<>?/"))
        while len(pw_chars) < n:
            pw_chars.append(secrets.choice(chars))
        secrets.SystemRandom().shuffle(pw_chars)
        pw = "".join(pw_chars)
        self.output.setText(pw)
        self.strength_bar.setValue(password_strength(pw)[0])

    def _copy(self):
        QApplication.clipboard().setText(self.output.text())

    def get_password(self):
        return self.output.text()


class EntryEditorDialog(QDialog):
    def __init__(self, parent, enc_key, mac_key, type_id, existing=None, folders=None):
        super().__init__(parent)
        self.enc_key, self.mac_key = enc_key, mac_key
        self.type_id = type_id
        self.folders = folders or []
        self.setWindowTitle(("Edit " if existing else "New ") + TYPE_NAMES[type_id])
        self.setModal(True)
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        top.addWidget(QLabel("Folder:"))
        self.folder_combo = QComboBox()
        self.folder_combo.addItem("(No folder)", None)
        for fid, name_c in self.folders:
            try: name = decrypt_aes256(enc_key, mac_key, name_c)
            except Exception: name = "(unreadable)"
            self.folder_combo.addItem(name, fid)
        top.addWidget(self.folder_combo)
        self.fav = QCheckBox("Favorite")
        top.addWidget(self.fav)
        layout.addLayout(top)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        form_widget = QWidget(); self.form = QFormLayout(form_widget)
        scroll.setWidget(form_widget)
        layout.addWidget(scroll, 1)
        self.fields = {}
        if type_id == TYPE_LOGIN:
            data = existing or empty_login()
            self._add("uri", "URI (website):", data.get("uri", ""))
            self._add("username", "Username:", data.get("username", ""))
            pw_row = QHBoxLayout()
            self.pw_field = QLineEdit(); self.pw_field.setText(data.get("password", ""))
            self.pw_field.setEchoMode(QLineEdit.Password)
            self.pw_strength = QProgressBar(); self.pw_strength.setMaximum(4)
            self.pw_strength.setValue(password_strength(data.get("password", ""))[0])
            self.pw_field.textChanged.connect(
                lambda t: self.pw_strength.setValue(password_strength(t)[0]))
            toggle = QPushButton("Show"); toggle.setCheckable(True)
            toggle.toggled.connect(lambda c: self.pw_field.setEchoMode(
                QLineEdit.Normal if c else QLineEdit.Password))
            gen = QPushButton("Generate"); gen.clicked.connect(self._gen_password)
            pw_row.addWidget(self.pw_field); pw_row.addWidget(toggle); pw_row.addWidget(gen)
            self.form.addRow("Password:", pw_row)
            self.form.addRow("", self.pw_strength)
            self._add("totp", "TOTP (2FA) key:", data.get("totp", ""))
            self._add_notes(data.get("notes", ""))
        elif type_id == TYPE_NOTE:
            data = existing or empty_note()
            self._add_notes(data.get("notes", ""))
        elif type_id == TYPE_CARD:
            data = existing or empty_card()
            self._add("cardholder", "Cardholder name:", data.get("cardholder", ""))
            self._add("number", "Number:", data.get("number", ""), pw=True)
            brand = QComboBox(); brand.setEditable(True)
            brand.addItems(["Visa", "Mastercard", "Amex", "Discover", "Other"])
            if data.get("brand"): brand.setCurrentText(data["brand"])
            self.fields["brand"] = brand
            self.form.addRow("Brand:", brand)
            self._add("exp_month", "Exp. month (MM):", data.get("exp_month", ""))
            self._add("exp_year", "Exp. year (YYYY):", data.get("exp_year", ""))
            self._add("code", "Security code (CVV):", data.get("code", ""), pw=True)
            self._add_notes(data.get("notes", ""))
        elif type_id == TYPE_IDENTITY:
            data = existing or empty_identity()
            title = QComboBox(); title.addItems(["", "Mr", "Mrs", "Ms", "Dr"])
            if data.get("title"): title.setCurrentText(data["title"])
            self.fields["title"] = title
            self.form.addRow("Title:", title)
            for k, label in [
                ("first", "First name"), ("middle", "Middle"), ("last", "Last name"),
                ("username", "Username"), ("company", "Company"),
                ("email", "Email"), ("phone", "Phone"),
                ("address1", "Address 1"), ("address2", "Address 2"),
                ("city", "City"), ("state", "State/Province"),
                ("postal", "Postal code"), ("country", "Country"),
                ("ssn", "Social Security #"), ("passport", "Passport #"),
            ]:
                self._add(k, label + ":", data.get(k, ""), pw=(k in ("ssn", "passport")))
            self._add_notes(data.get("notes", ""))
        btns = QHBoxLayout()
        save = QPushButton("Save"); save.clicked.connect(self._save)
        cancel = QPushButton("Cancel"); cancel.clicked.connect(self.reject)
        btns.addStretch(); btns.addWidget(save); btns.addWidget(cancel)
        layout.addLayout(btns)
        if existing and "folder_id" in existing:
            idx = self.folder_combo.findData(existing["folder_id"])
            if idx >= 0: self.folder_combo.setCurrentIndex(idx)
        if existing and existing.get("favorite"):
            self.fav.setChecked(True)

    def _add(self, key, label, value, pw=False):
        le = QLineEdit(); le.setText(value)
        if pw: le.setEchoMode(QLineEdit.Password)
        self.fields[key] = le
        self.form.addRow(label, le)

    def _add_notes(self, value):
        self.notes = QTextEdit(); self.notes.setPlainText(value)
        self.notes.setMaximumHeight(120)
        self.form.addRow("Notes:", self.notes)

    def _gen_password(self):
        dlg = GeneratorDialog(self)
        if dlg.exec_() == QDialog.Accepted:
            self.pw_field.setText(dlg.get_password())

    def _save(self):
        self.accept()

    def get_data(self) -> Dict[str, Any]:
        data = {}
        for k, w in self.fields.items():
            if isinstance(w, QLineEdit): data[k] = w.text()
            elif isinstance(w, QComboBox): data[k] = w.currentText()
        data["notes"] = self.notes.toPlainText()
        return {"folder_id": self.folder_combo.currentData(),
                "favorite": 1 if self.fav.isChecked() else 0, "data": data}


class SettingsDialog(QDialog):
    def __init__(self, parent, db: VaultDB):
        super().__init__(parent)
        self.db = db
        self.setWindowTitle("Settings")
        self.setModal(True)
        self.setMinimumWidth(420)
        layout = QFormLayout(self)
        self.clip_timeout = QSpinBox(); self.clip_timeout.setRange(0, 600)
        self.clip_timeout.setSuffix(" s")
        self.clip_timeout.setValue(int(db.get_setting("clip_timeout", CLIPBOARD_CLEAR_SECONDS)))
        layout.addRow("Clipboard auto-clear:", self.clip_timeout)
        self.lock_timeout = QSpinBox(); self.lock_timeout.setRange(0, 120)
        self.lock_timeout.setSuffix(" min (0 = never)")
        self.lock_timeout.setValue(int(db.get_setting("lock_timeout", AUTO_LOCK_MINUTES)))
        layout.addRow("Auto-lock:", self.lock_timeout)
        self.theme = QComboBox(); self.theme.addItems(["Light", "Dark"])
        self.theme.setCurrentText(db.get_setting("theme", "Light"))
        layout.addRow("Theme:", self.theme)
        btns = QHBoxLayout()
        save = QPushButton("Save"); save.clicked.connect(self.accept)
        cancel = QPushButton("Cancel"); cancel.clicked.connect(self.reject)
        btns.addWidget(save); btns.addWidget(cancel)
        layout.addRow(btns)

    def values(self):
        return {"clip_timeout": self.clip_timeout.value(),
                "lock_timeout": self.lock_timeout.value(),
                "theme": self.theme.currentText()}


class HealthReportDialog(QDialog):
    def __init__(self, parent, items: List[Tuple], enc_key, mac_key):
        super().__init__(parent)
        self.setWindowTitle("Password Health Report")
        self.setMinimumSize(700, 500)
        layout = QVBoxLayout(self)
        weak, reused, empty, total = [], {}, 0, 0
        for iid, fid, t, fav, del_, data_c, upd in items:
            if t != TYPE_LOGIN: continue
            try: data = json.loads(decrypt_aes256(enc_key, mac_key, data_c))
            except Exception: continue
            total += 1
            pw = data.get("password", "")
            if not pw: empty += 1; continue
            s, _ = password_strength(pw)
            if s <= 1: weak.append((iid, data.get("uri", ""), s))
            reused.setdefault(pw, []).append((iid, data.get("uri", "")))
        reused = {k: v for k, v in reused.items() if len(v) > 1}
        layout.addWidget(QLabel(f"<b>Analyzed {total} logins.</b>"))
        tabs = QTabWidget()
        w = QWidget(); wl = QVBoxLayout(w)
        wl.addWidget(QLabel(f"<b>{len(weak)} weak passwords</b>"))
        tbl = QTableWidget(len(weak), 2)
        tbl.setHorizontalHeaderLabels(["Website", "Strength"])
        for i, (iid, uri, s) in enumerate(weak):
            tbl.setItem(i, 0, QTableWidgetItem(uri or "(no uri)"))
            tbl.setItem(i, 1, QTableWidgetItem(password_strength(
                json.loads(decrypt_aes256(enc_key, mac_key,
                    next(x[5] for x in items if x[0]==iid))).get("password",""))[1]))
        wl.addWidget(tbl); tabs.addTab(w, f"Weak ({len(weak)})")
        r = QWidget(); rl = QVBoxLayout(r)
        rl.addWidget(QLabel(f"<b>{len(reused)} reused passwords</b>"))
        tbl = QTableWidget(sum(len(v) for v in reused.values()), 2)
        tbl.setHorizontalHeaderLabels(["Password (hash)", "Used at"])
        row = 0
        for pw, uses in reused.items():
            h = hashlib.sha256(pw.encode()).hexdigest()[:12] + "..."
            for iid, uri in uses:
                tbl.setItem(row, 0, QTableWidgetItem(h))
                tbl.setItem(row, 1, QTableWidgetItem(uri or "(no uri)"))
                row += 1
        rl.addWidget(tbl); tabs.addTab(r, f"Reused ({len(reused)})")
        e = QWidget(); el = QVBoxLayout(e)
        el.addWidget(QLabel(f"<b>{empty} logins with no password</b>"))
        el.addStretch(); tabs.addTab(e, f"Empty ({empty})")
        layout.addWidget(tabs)
        btn = QPushButton("Close"); btn.clicked.connect(self.accept)
        layout.addWidget(btn)


# ============================================================================
# Main window
# ============================================================================
class VaultWindow(QMainWindow):
    def __init__(self, db: VaultDB, enc_key: bytes, mac_key: bytes,
                 check_cipher: str, master_password: str):
        super().__init__()
        self.db = db
        self.enc_key = enc_key
        self.mac_key = mac_key
        self.check_cipher = check_cipher
        self.master_password = master_password
        self.setWindowTitle("SecureVault")
        self.resize(1100, 700)
        self.clip_timer = QTimer(self)
        self.clip_timer.setSingleShot(True)
        self.clip_timer.timeout.connect(self._clear_clipboard)
        self.clip_expected = ""
        self.activity_timer = QTimer(self)
        self.activity_timer.setInterval(30_000)
        self.activity_timer.timeout.connect(self._check_lock)
        self.activity_timer.start()
        self.last_activity = time.time()
        self.sync = SyncClient(db, enc_key, mac_key)
        self.sync.load_config()
        self._build_ui()
        self._apply_theme()
        self.refresh_all()

    def _build_ui(self):
        central = QWidget(); self.setCentralWidget(central)
        root = QHBoxLayout(central); root.setContentsMargins(0, 0, 0, 0)
        splitter = QSplitter(Qt.Horizontal); root.addWidget(splitter)
        side = QWidget(); side.setMinimumWidth(220); side.setMaximumWidth(320)
        side_layout = QVBoxLayout(side); side_layout.setContentsMargins(6, 6, 6, 6)
        self.filter_tabs = QTreeWidget(); self.filter_tabs.setHeaderHidden(True)
        self.filter_tabs.itemClicked.connect(self._on_filter_click)
        root_item = QTreeWidgetItem(self.filter_tabs, ["All Vaults"])
        root_item.setData(0, Qt.UserRole, ("all", None))
        fav_item = QTreeWidgetItem(self.filter_tabs, ["Favorites"])
        fav_item.setData(0, Qt.UserRole, ("favorites", None))
        types_item = QTreeWidgetItem(self.filter_tabs, ["Type"])
        for t, name in TYPE_NAMES.items():
            c = QTreeWidgetItem(types_item, [name])
            c.setData(0, Qt.UserRole, ("type", t))
        types_item.setExpanded(True)
        self.folder_root = QTreeWidgetItem(self.filter_tabs, ["Folders"])
        self.folder_root.setExpanded(True)
        trash = QTreeWidgetItem(self.filter_tabs, ["Trash"])
        trash.setData(0, Qt.UserRole, ("trash", None))
        side_layout.addWidget(self.filter_tabs, 1)
        btns = QVBoxLayout()
        add_btn = QPushButton("+ New Item"); add_btn.clicked.connect(self._new_item_menu)
        folder_btn = QPushButton("+ New Folder"); folder_btn.clicked.connect(self._new_folder)
        btns.addWidget(add_btn); btns.addWidget(folder_btn)
        side_layout.addLayout(btns)
        splitter.addWidget(side)
        main_split = QSplitter(Qt.Horizontal)
        list_w = QWidget(); list_layout = QVBoxLayout(list_w)
        self.search = QLineEdit(); self.search.setPlaceholderText("Search vault...")
        self.search.textChanged.connect(self._refresh_list)
        list_layout.addWidget(self.search)
        self.item_list = QTableWidget(0, 3)
        self.item_list.setHorizontalHeaderLabels(["Name", "Username / Info", "Updated"])
        self.item_list.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.item_list.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.item_list.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.item_list.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.item_list.setSelectionMode(QAbstractItemView.SingleSelection)
        self.item_list.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.item_list.verticalHeader().setVisible(False)
        self.item_list.itemSelectionChanged.connect(self._on_item_selected)
        list_layout.addWidget(self.item_list)
        main_split.addWidget(list_w)
        self.detail = QScrollArea(); self.detail.setWidgetResizable(True)
        self.detail_widget = QWidget()
        self.detail_layout = QVBoxLayout(self.detail_widget)
        self.detail.setWidget(self.detail_widget)
        main_split.addWidget(self.detail)
        main_split.setSizes([400, 600])
        splitter.addWidget(main_split)
        splitter.setSizes([240, 860])
        mb = self.menuBar()
        file_m = mb.addMenu("File")
        act_lock = QAction("Lock Vault", self); act_lock.triggered.connect(self._lock)
        file_m.addAction(act_lock); file_m.addSeparator()
        act_imp = QAction("Import...", self); act_imp.triggered.connect(self._import)
        act_exp = QAction("Export...", self); act_exp.triggered.connect(self._export)
        file_m.addAction(act_imp); file_m.addAction(act_exp); file_m.addSeparator()
        act_quit = QAction("Quit", self); act_quit.triggered.connect(self.close)
        file_m.addAction(act_quit)
        tools_m = mb.addMenu("Tools")
        act_gen = QAction("Password Generator", self); act_gen.triggered.connect(self._open_generator)
        act_health = QAction("Password Health Report", self); act_health.triggered.connect(self._health_report)
        act_settings = QAction("Settings", self); act_settings.triggered.connect(self._settings)
        act_chpw = QAction("Change Master Password", self); act_chpw.triggered.connect(self._change_master)
        tools_m.addAction(act_gen); tools_m.addAction(act_health)
        tools_m.addSeparator(); tools_m.addAction(act_settings); tools_m.addAction(act_chpw)
        sync_m = mb.addMenu("Sync")
        act_cfg = QAction("Configure Sync...", self); act_cfg.triggered.connect(self._sync_config)
        act_push = QAction("Push to Cloud", self); act_push.triggered.connect(self._sync_push)
        act_pull = QAction("Pull from Cloud", self); act_pull.triggered.connect(self._sync_pull)
        sync_m.addAction(act_cfg); sync_m.addAction(act_push); sync_m.addAction(act_pull)
        help_m = mb.addMenu("Help")
        act_about = QAction("About", self); act_about.triggered.connect(self._about)
        help_m.addAction(act_about)
        self.status = self.statusBar()
        self.status.showMessage("Vault unlocked")
        self.current_filter = ("all", None)

    def _apply_theme(self):
        theme = self.db.get_setting("theme", "Light")
        if theme == "Dark":
            p = QPalette()
            p.setColor(QPalette.Window, QColor(30, 30, 30))
            p.setColor(QPalette.WindowText, QColor(220, 220, 220))
            p.setColor(QPalette.Base, QColor(40, 40, 40))
            p.setColor(QPalette.Text, QColor(220, 220, 220))
            p.setColor(QPalette.Button, QColor(55, 55, 55))
            p.setColor(QPalette.ButtonText, QColor(220, 220, 220))
            p.setColor(QPalette.Highlight, QColor(0, 120, 215))
            p.setColor(QPalette.HighlightedText, QColor(255, 255, 255))
            QApplication.instance().setPalette(p)
        else:
            QApplication.instance().setPalette(QApplication.style().standardPalette())

    def refresh_all(self):
        self._refresh_folders(); self._refresh_list()

    def _refresh_folders(self):
        while self.folder_root.childCount():
            self.folder_root.takeChild(0)
        for fid, name_c in self.db.list_folders():
            try: name = decrypt_aes256(self.enc_key, self.mac_key, name_c)
            except Exception: name = "(unreadable)"
            c = QTreeWidgetItem(self.folder_root, [name])
            c.setData(0, Qt.UserRole, ("folder", fid))

    def _decrypt_item_data(self, data_cipher: str) -> Dict[str, Any]:
        try: return json.loads(decrypt_aes256(self.enc_key, self.mac_key, data_cipher))
        except Exception: return {}

    def _refresh_list(self):
        self.item_list.setRowCount(0)
        include_deleted = self.current_filter[0] == "trash"
        items = self.db.list_items(include_deleted=include_deleted)
        search = self.search.text().lower()
        rows = []
        for iid, fid, t, fav, del_, data_c, upd in items:
            if self.current_filter[0] == "favorites" and not fav: continue
            if self.current_filter[0] == "type" and t != self.current_filter[1]: continue
            if self.current_filter[0] == "folder" and fid != self.current_filter[1]: continue
            data = self._decrypt_item_data(data_c)
            if t == TYPE_LOGIN:
                name = data.get("uri", "") or "(no uri)"; sub = data.get("username", "")
            elif t == TYPE_CARD:
                n = data.get("number", "")
                name = f"{data.get('brand','Card')} **** {n[-4:]}" if len(n) >= 4 else data.get("cardholder", "Card")
                sub = f"Exp {data.get('exp_month','')}/{data.get('exp_year','')}"
            elif t == TYPE_IDENTITY:
                name = f"{data.get('first','')} {data.get('last','')}".strip() or "Identity"
                sub = data.get("email", "")
            else:
                name = "Secure Note"; sub = (data.get("notes", "") or "")[:40]
            if search and search not in name.lower() and search not in sub.lower(): continue
            rows.append((iid, t, fav, del_, name, sub, upd))
        self.item_list.setRowCount(len(rows))
        for i, (iid, t, fav, del_, name, sub, upd) in enumerate(rows):
            prefix = " * " if fav else ""
            if del_: prefix = "[T] "
            type_icon = {TYPE_LOGIN: "[L]", TYPE_NOTE: "[N]", TYPE_CARD: "[C]", TYPE_IDENTITY: "[I]"}[t]
            self.item_list.setItem(i, 0, QTableWidgetItem(prefix + type_icon + " " + name))
            self.item_list.setItem(i, 1, QTableWidgetItem(sub))
            dt = datetime.datetime.fromtimestamp(upd).strftime("%Y-%m-%d %H:%M")
            self.item_list.setItem(i, 2, QTableWidgetItem(dt))
            self.item_list.item(i, 0).setData(Qt.UserRole, iid)

    def _on_filter_click(self, item, col):
        data = item.data(0, Qt.UserRole)
        if data: self.current_filter = data; self._refresh_list()

    def _on_item_selected(self):
        rows = self.item_list.selectionModel().selectedRows()
        if not rows: return
        iid = self.item_list.item(rows[0].row(), 0).data(Qt.UserRole)
        self._show_detail(iid)

    def _show_detail(self, iid: int):
        while self.detail_layout.count():
            w = self.detail_layout.takeAt(0).widget()
            if w: w.deleteLater()
        row = self.db.get_item(iid)
        if not row: return
        _, fid, t, fav, del_, data_c = row
        data = self._decrypt_item_data(data_c)
        header = QFrame(); header.setStyleSheet("background: palette(midlight); padding: 8px;")
        hl = QHBoxLayout(header)
        type_icon = {TYPE_LOGIN: "[L]", TYPE_NOTE: "[N]", TYPE_CARD: "[C]", TYPE_IDENTITY: "[I]"}[t]
        hl.addWidget(QLabel(f"<b>{type_icon} {TYPE_NAMES[t]}</b>"))
        hl.addStretch()
        if not del_:
            edit = QPushButton("Edit"); edit.clicked.connect(lambda: self._edit_item(iid))
            delb = QPushButton("Delete"); delb.clicked.connect(lambda: self._delete_item(iid))
            hl.addWidget(edit); hl.addWidget(delb)
        else:
            res = QPushButton("Restore"); res.clicked.connect(lambda: self._restore_item(iid))
            pdel = QPushButton("Permanently Delete"); pdel.clicked.connect(lambda: self._perm_delete(iid))
            hl.addWidget(res); hl.addWidget(pdel)
        self.detail_layout.addWidget(header)
        if t == TYPE_LOGIN:
            self._add_field("URI", data.get("uri", ""), link=True)
            self._add_field("Username", data.get("username", ""), copy=True)
            self._add_field("Password", data.get("password", ""), secret=True, copy=True, item_id=iid)
            if data.get("totp"): self._add_totp(data["totp"])
            if data.get("notes"): self._add_field("Notes", data["notes"], multiline=True)
        elif t == TYPE_NOTE:
            self._add_field("Note", data.get("notes", ""), multiline=True)
        elif t == TYPE_CARD:
            self._add_field("Cardholder", data.get("cardholder", ""))
            self._add_field("Number", data.get("number", ""), secret=True, copy=True)
            self._add_field("Brand", data.get("brand", ""))
            self._add_field("Expiration", f"{data.get('exp_month','')}/{data.get('exp_year','')}")
            self._add_field("Security Code", data.get("code", ""), secret=True, copy=True)
            if data.get("notes"): self._add_field("Notes", data["notes"], multiline=True)
        elif t == TYPE_IDENTITY:
            for k, label in [
                ("title", "Title"), ("first", "First"), ("middle", "Middle"), ("last", "Last"),
                ("username", "Username"), ("company", "Company"),
                ("email", "Email"), ("phone", "Phone"),
                ("address1", "Address 1"), ("address2", "Address 2"),
                ("city", "City"), ("state", "State"), ("postal", "Postal"), ("country", "Country"),
                ("ssn", "SSN"), ("passport", "Passport"),
            ]:
                v = data.get(k, "")
                if v: self._add_field(label, v, secret=(k in ("ssn", "passport")), copy=True)
            if data.get("notes"): self._add_field("Notes", data["notes"], multiline=True)
        if t == TYPE_LOGIN:
            hist = self.db.get_pw_history(iid)
            if hist:
                box = QGroupBox(f"Password History ({len(hist)})")
                bl = QVBoxLayout(box)
                for hid, pw_c, used in hist:
                    row = QHBoxLayout()
                    try: pw = decrypt_aes256(self.enc_key, self.mac_key, pw_c)
                    except Exception: pw = "(unreadable)"
                    dt = datetime.datetime.fromtimestamp(used).strftime("%Y-%m-%d %H:%M")
                    le = QLineEdit("*" * 12); le.setReadOnly(True)
                    show = QPushButton("Show"); show.setCheckable(True)
                    def toggle(c, le=le, pw=pw):
                        le.setText(pw if c else "*" * 12)
                    show.toggled.connect(toggle)
                    cp = QPushButton("Copy"); cp.clicked.connect(lambda _, x=pw: self._copy(x, iid))
                    row.addWidget(QLabel(dt)); row.addWidget(le); row.addWidget(show); row.addWidget(cp)
                    w = QWidget(); w.setLayout(row); bl.addWidget(w)
                self.detail_layout.addWidget(box)
        self.detail_layout.addStretch()

    def _add_field(self, label, value, secret=False, copy=False, link=False,
                   multiline=False, item_id=None):
        if not value: return
        row = QHBoxLayout()
        row.addWidget(QLabel(f"<b>{label}:</b>"))
        if multiline:
            te = QTextEdit(); te.setPlainText(value); te.setReadOnly(True)
            te.setMaximumHeight(80); row.addWidget(te, 1)
        elif link:
            btn = QPushButton(value); btn.setStyleSheet("text-align: left; border: none; color: palette(link);")
            btn.clicked.connect(lambda: webbrowser.open(value if value.startswith("http") else "https://" + value))
            row.addWidget(btn, 1)
        else:
            le = QLineEdit(); le.setReadOnly(True)
            le.setText("*" * 16 if secret else value)
            row.addWidget(le, 1)
            if secret:
                show = QPushButton("Show"); show.setCheckable(True)
                def toggle(c, le=le, v=value):
                    le.setText(v if c else "*" * 16)
                show.toggled.connect(toggle)
                row.addWidget(show)
        if copy:
            cp = QPushButton("Copy")
            if secret:
                cp.clicked.connect(lambda: self._require_master_then(lambda: self._copy(value, item_id)))
            else:
                cp.clicked.connect(lambda: self._copy(value, item_id))
            row.addWidget(cp)
        w = QWidget(); w.setLayout(row)
        self.detail_layout.addWidget(w)

    def _add_totp(self, uri):
        if not HAS_OTP:
            self._add_field("TOTP", "(install pyotp for TOTP support)"); return
        try:
            totp = pyotp.TOTP.from_uri(uri) if uri.startswith("otpauth://") else pyotp.TOTP(uri)
        except Exception:
            self._add_field("TOTP", "(invalid key)"); return
        row = QHBoxLayout()
        row.addWidget(QLabel("<b>TOTP:</b>"))
        code_lbl = QLabel("<b style='font-size:18pt; font-family:monospace'>" + totp.now() + "</b>")
        row.addWidget(code_lbl)
        remaining = 30 - (int(time.time()) % 30)
        row.addWidget(QLabel(f"({remaining}s)"))
        cp = QPushButton("Copy"); cp.clicked.connect(lambda: self._copy(totp.now()))
        row.addWidget(cp)
        w = QWidget(); w.setLayout(row)
        self.detail_layout.addWidget(w)
        def refresh():
            try: code_lbl.setText("<b style='font-size:18pt; font-family:monospace'>" + totp.now() + "</b>")
            except Exception: pass
        timer = QTimer(self); timer.timeout.connect(refresh); timer.start(1000)
        w._timer = timer

    def _touch_activity(self):
        self.last_activity = time.time()

    def _check_lock(self):
        timeout = int(self.db.get_setting("lock_timeout", AUTO_LOCK_MINUTES))
        if timeout > 0 and (time.time() - self.last_activity) > timeout * 60:
            self._lock()

    def _lock(self):
        self.enc_key = None; self.mac_key = None
        QMessageBox.information(self, "Locked", "Vault locked. Restart to unlock.")
        self.close()

    def _copy(self, text, item_id=None):
        QApplication.clipboard().setText(text)
        self.clip_expected = text
        timeout = int(self.db.get_setting("clip_timeout", CLIPBOARD_CLEAR_SECONDS))
        if timeout > 0: self.clip_timer.start(timeout * 1000)
        self.status.showMessage(f"Copied to clipboard (clears in {timeout}s)", 3000)

    def _clear_clipboard(self):
        if QApplication.clipboard().text() == self.clip_expected:
            QApplication.clipboard().clear()
            self.status.showMessage("Clipboard cleared", 2000)

    def _require_master_then(self, callback):
        dlg = VerifyMasterDialog(self, self.enc_key, self.mac_key, self.check_cipher)
        if dlg.exec_() == QDialog.Accepted: callback()

    def _new_item_menu(self):
        menu = QMenu(self)
        for t, name in TYPE_NAMES.items():
            act = menu.addAction(name)
            act.triggered.connect(lambda _, t=t: self._new_item(t))
        menu.exec_(QApplication.instance().activeWindow().mapToGlobal(
            self.sender().rect().bottomLeft() if hasattr(self, 'sender') and self.sender() else
            self.mapToGlobal(self.rect().center())))

    def _new_item(self, type_id):
        folders = self.db.list_folders()
        dlg = EntryEditorDialog(self, self.enc_key, self.mac_key, type_id, folders=folders)
        if dlg.exec_() != QDialog.Accepted: return
        info = dlg.get_data()
        data_cipher = encrypt_aes256(self.enc_key, self.mac_key, json.dumps(info["data"]))
        self.db.add_item(info["folder_id"], type_id, info["favorite"], data_cipher)
        self.refresh_all()

    def _edit_item(self, iid):
        row = self.db.get_item(iid)
        if not row: return
        _, fid, t, fav, del_, data_c = row
        data = self._decrypt_item_data(data_c)
        data["folder_id"] = fid; data["favorite"] = fav
        folders = self.db.list_folders()
        dlg = EntryEditorDialog(self, self.enc_key, self.mac_key, t, existing=data, folders=folders)
        if dlg.exec_() != QDialog.Accepted: return
        info = dlg.get_data()
        if t == TYPE_LOGIN:
            old_pw = data.get("password", "")
            new_pw = info["data"].get("password", "")
            if old_pw and old_pw != new_pw:
                self.db.push_pw_history(iid, encrypt_aes256(self.enc_key, self.mac_key, old_pw))
        data_cipher = encrypt_aes256(self.enc_key, self.mac_key, json.dumps(info["data"]))
        self.db.update_item(iid, info["folder_id"], t, info["favorite"], data_cipher)
        self.refresh_all(); self._show_detail(iid)

    def _delete_item(self, iid):
        if QMessageBox.question(self, "Move to Trash?", "Move this item to trash?") == QMessageBox.Yes:
            self.db.soft_delete(iid); self.refresh_all()

    def _restore_item(self, iid):
        self.db.restore(iid); self.refresh_all()

    def _perm_delete(self, iid):
        if QMessageBox.warning(self, "Permanently delete?", "This cannot be undone.") == QMessageBox.Yes:
            self.db.hard_delete(iid); self.refresh_all()

    def _new_folder(self):
        name, ok = QInputDialog.getText(self, "New Folder", "Folder name:")
        if not ok or not name.strip(): return
        cipher = encrypt_aes256(self.enc_key, self.mac_key, name.strip())
        self.db.add_folder(cipher); self._refresh_folders()

    def _open_generator(self):
        hist = []
        for _, _, t, _, _, data_c, _ in self.db.list_items():
            if t != TYPE_LOGIN: continue
            data = self._decrypt_item_data(data_c)
            if data.get("password"): hist.append(data["password"])
        dlg = GeneratorDialog(self, history=hist[-5:])
        dlg.exec_()

    def _health_report(self):
        items = self.db.list_items()
        HealthReportDialog(self, items, self.enc_key, self.mac_key).exec_()

    def _settings(self):
        dlg = SettingsDialog(self, self.db)
        if dlg.exec_() == QDialog.Accepted:
            v = dlg.values()
            for k, val in v.items(): self.db.set_setting(k, val)
            self._apply_theme()

    def _change_master(self):
        self._require_master_then(self._do_change_master)

    def _do_change_master(self):
        dlg = MasterPasswordDialog(mode="create", parent=self)
        if dlg.exec_() != QDialog.Accepted: return
        new_pw = dlg.password
        salt, iters, _ = self.db.get_setup()
        new_enc, new_mac = derive_keys(new_pw, salt, iters)
        new_check = encrypt_aes256(new_enc, new_mac, MASTER_CHECK)
        old_enc, old_mac = self.enc_key, self.mac_key
        for fid, name_c in self.db.list_folders():
            try: name = decrypt_aes256(old_enc, old_mac, name_c)
            except Exception: continue
            self.db.conn.execute("UPDATE folders SET name_cipher=? WHERE id=?",
                                 (encrypt_aes256(new_enc, new_mac, name), fid))
        for iid, fid, t, fav, del_, data_c, upd in self.db.list_items(include_deleted=True):
            try: data = decrypt_aes256(old_enc, old_mac, data_c)
            except Exception: continue
            self.db.conn.execute("UPDATE items SET data_cipher=? WHERE id=?",
                                 (encrypt_aes256(new_enc, new_mac, data), iid))
        for hid, iid, pw_c, used in self.db.conn.execute(
                "SELECT id, item_id, pw_cipher, used_at FROM password_history").fetchall():
            try: pw = decrypt_aes256(old_enc, old_mac, pw_c)
            except Exception: continue
            self.db.conn.execute("UPDATE password_history SET pw_cipher=? WHERE id=?",
                                 (encrypt_aes256(new_enc, new_mac, pw), hid))
        self.db.conn.execute("UPDATE meta SET value=? WHERE key='check'", (new_check.encode(),))
        self.db.conn.commit()
        self.enc_key, self.mac_key, self.check_cipher = new_enc, new_mac, new_check
        QMessageBox.information(self, "Done", "Master password changed. All data re-encrypted.")

    def _import(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import", "", "CSV (*.csv);;JSON (*.json)")
        if not path: return
        try:
            if path.endswith(".csv"):
                with open(path, newline="", encoding="utf-8") as f:
                    reader = csv.DictReader(f); n = 0
                    for row in reader:
                        data = {"uri": row.get("login_uri", row.get("uri", "")),
                                "username": row.get("login_username", row.get("username", "")),
                                "password": row.get("login_password", row.get("password", "")),
                                "totp": row.get("login_totp", row.get("totp", "")),
                                "notes": row.get("notes", "")}
                        cipher = encrypt_aes256(self.enc_key, self.mac_key, json.dumps(data))
                        self.db.add_item(None, TYPE_LOGIN, 0, cipher); n += 1
                QMessageBox.information(self, "Imported", f"Imported {n} logins.")
            self.refresh_all()
        except Exception as e:
            QMessageBox.critical(self, "Import failed", str(e))

    def _export(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export", "", "CSV (*.csv)")
        if not path: return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["folder", "type", "name", "uri", "username",
                            "password", "totp", "notes", "favorite"])
                for iid, fid, t, fav, del_, data_c, _ in self.db.list_items():
                    data = self._decrypt_item_data(data_c)
                    folder_name = ""
                    if fid:
                        for f_id, f_c in self.db.list_folders():
                            if f_id == fid:
                                try: folder_name = decrypt_aes256(self.enc_key, self.mac_key, f_c)
                                except: pass
                                break
                    if t == TYPE_LOGIN:
                        w.writerow([folder_name, "login", data.get("uri",""),
                                    data.get("uri",""), data.get("username",""),
                                    data.get("password",""), data.get("totp",""),
                                    data.get("notes",""), fav])
            QMessageBox.information(self, "Exported", f"Exported to {path}")
        except Exception as e:
            QMessageBox.critical(self, "Export failed", str(e))

    def _about(self):
        QMessageBox.about(self, "SecureVault",
            "<b>SecureVault</b><br>"
            "A Bitwarden-comparable password manager ecosystem.<br><br>"
            "Desktop + Sync Server + Chrome Extension + Mobile App<br>"
            "AES-256-CBC + HMAC-SHA256, PBKDF2-SHA256 (600k iter)<br><br>"
            "Educational use only.")

    # ---- Sync ----
    def _sync_config(self):
        server, ok = QInputDialog.getText(self, "Sync Server",
            "Server URL:", text=self.sync.server_url)
        if not ok: return
        self.sync.server_url = server
        username, ok = QInputDialog.getText(self, "Username", "Username:")
        if not ok: return
        try:
            self.sync.login(username, self.master_password)
            QMessageBox.information(self, "Sync", "Logged in.")
        except Exception:
            try:
                self.sync.register(username, self.master_password)
                QMessageBox.information(self, "Sync", "Account created & logged in.")
            except Exception as e:
                QMessageBox.critical(self, "Sync error", str(e))

    def _sync_push(self):
        if not self.sync.token:
            QMessageBox.warning(self, "Sync", "Configure sync first."); return
        try:
            result = self.sync.push(self.master_password)
            QMessageBox.information(self, "Sync", f"Pushed. Version: {result.get('version')}")
        except Exception as e:
            QMessageBox.critical(self, "Push failed", str(e))

    def _sync_pull(self):
        if not self.sync.token:
            QMessageBox.warning(self, "Sync", "Configure sync first."); return
        reply = QMessageBox.question(self, "Pull",
            "Merge with local vault? (No = overwrite local)",
            QMessageBox.Yes | QMessageBox.No | QMessageBox.Cancel)
        if reply == QMessageBox.Cancel: return
        merge = reply == QMessageBox.Yes
        try:
            result = self.sync.pull(self.master_password, merge=merge)
            QMessageBox.information(self, "Sync", f"Pulled {result.get('items', 0)} items.")
            self.refresh_all()
        except Exception as e:
            QMessageBox.critical(self, "Pull failed", str(e))

    def mousePressEvent(self, e):
        self._touch_activity(); super().mousePressEvent(e)
    def keyPressEvent(self, e):
        self._touch_activity(); super().keyPressEvent(e)


# ============================================================================
# Entry point
# ============================================================================
def main():
    app = QApplication(sys.argv)
    apply_theme(app, 'dark')  # gc-theme
    app.setFont(QFont("Segoe UI", 10))
    db = VaultDB()
    if not db.is_initialized():
        dlg = MasterPasswordDialog(mode="create")
        if dlg.exec_() != QDialog.Accepted: sys.exit(0)
        master = dlg.password
        salt = secrets.token_bytes(SALT_BYTES)
        iters = KDF_ITERATIONS
        enc_key, mac_key = derive_keys(master, salt, iters)
        check = encrypt_aes256(enc_key, mac_key, MASTER_CHECK)
        db.store_setup(salt, iters, check)
    else:
        dlg = MasterPasswordDialog(mode="unlock")
        if dlg.exec_() != QDialog.Accepted: sys.exit(0)
        master = dlg.password
        salt, iters, check = db.get_setup()
        enc_key, mac_key = derive_keys(master, salt, iters)
        try:
            if decrypt_aes256(enc_key, mac_key, check) != MASTER_CHECK:
                raise Exception
        except Exception:
            QMessageBox.critical(None, "Wrong password", "Master password is incorrect.")
            sys.exit(1)
    win = VaultWindow(db, enc_key, mac_key, check, master)
    win.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
