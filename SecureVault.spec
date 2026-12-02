# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = ['PyQt5.QtCore', 'PyQt5.QtGui', 'PyQt5.QtWidgets', 'cryptography.hazmat.backends.openssl', 'cryptography.hazmat.primitives.ciphers.aead', 'flask_cors', 'sqlite3', 'pyotp']
hiddenimports += collect_submodules('flask')
hiddenimports += collect_submodules('jinja2')
hiddenimports += collect_submodules('cryptography')


a = Analysis(
    ['F:\\Projects\\SecureVault\\launcher.py'],
    pathex=[],
    binaries=[],
    datas=[('F:\\Projects\\SecureVault\\vault.py', '.'), ('F:\\Projects\\SecureVault\\server', 'server')],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['PyQt5.QtWebEngineWidgets', 'PyQt5.QtWebEngineCore', 'PyQt5.QtBluetooth', 'PyQt5.QtMultimedia', 'PyQt5.QtQuick', 'PyQt5.QtQml', 'matplotlib', 'numpy', 'pandas', 'tkinter', 'PIL'],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SecureVault',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['F:\\Projects\\SecureVault\\icon.ico'],
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='SecureVault',
)
