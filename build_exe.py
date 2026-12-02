"""
Build SecureVault.exe — launcher + desktop vault + sync server in one binary.

WHAT GETS BUNDLED
    launcher.py   entry point; starts the server, waits for health, opens the GUI
    vault.py      desktop vault (PyQt5) — imported by the launcher
    server/       Flask sync API — its server.py is shipped as DATA and run by
                  the launcher as a child process, so a crashed GUI never takes
                  the server down with it and vice versa

WHY server.py IS DATA, NOT AN IMPORT
    The server must be a separate process. Importing it would share GIL and
    memory with PyQt, and a segfault in Qt would kill the sync service that the
    Chrome extension and phone depend on.

BUILD
    python build_exe.py            # normal build
    python build_exe.py --debug    # console window, keeps stdout for diagnosis

OUTPUT
    dist/SecureVault/SecureVault.exe   (onedir — starts fast; PyQt payloads are
                                        large and onefile extracts on every run)
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "SecureVault"
ENTRY = "launcher.py"


def main() -> int:
    debug = "--debug" in sys.argv
    out = os.path.join(HERE, "dist")
    work = os.path.join(HERE, "build")
    for d in (out, work):
        if os.path.isdir(d):
            shutil.rmtree(d, ignore_errors=True)

    sep = os.pathsep  # ';' on Windows

    args = [
        sys.executable, "-m", "PyInstaller",
        "--name", NAME,
        "--noconfirm",
        "--clean",
        "--onedir",
        "--distpath", out,
        "--workpath", work,
        "--specpath", HERE,
        # vault.py is imported by the launcher, so it must be importable at runtime
        "--add-data", f"{os.path.join(HERE, 'vault.py')}{sep}.",
        # the server is spawned as a script, so ship the directory as data
        "--add-data", f"{os.path.join(HERE, 'server')}{sep}server",
        "--hidden-import", "PyQt5.QtCore",
        "--hidden-import", "PyQt5.QtGui",
        "--hidden-import", "PyQt5.QtWidgets",
        "--hidden-import", "cryptography.hazmat.backends.openssl",
        "--hidden-import", "cryptography.hazmat.primitives.ciphers.aead",
        "--hidden-import", "flask_cors",
        "--hidden-import", "sqlite3",
        "--hidden-import", "pyotp",
        "--collect-submodules", "flask",
        "--collect-submodules", "jinja2",
        "--collect-submodules", "cryptography",
        # drop the heavy Qt pieces this app never touches
        "--exclude-module", "PyQt5.QtWebEngineWidgets",
        "--exclude-module", "PyQt5.QtWebEngineCore",
        "--exclude-module", "PyQt5.QtBluetooth",
        "--exclude-module", "PyQt5.QtMultimedia",
        "--exclude-module", "PyQt5.QtQuick",
        "--exclude-module", "PyQt5.QtQml",
        "--exclude-module", "matplotlib",
        "--exclude-module", "numpy",
        "--exclude-module", "pandas",
        "--exclude-module", "tkinter",
        "--exclude-module", "PIL",
    ]

    if debug:
        args.append("--console")
    else:
        args.append("--windowed")
        if os.path.isfile(os.path.join(HERE, "icon.ico")):
            args += ["--icon", os.path.join(HERE, "icon.ico")]

    args.append(os.path.join(HERE, ENTRY))

    print("Building %s%s..." % (NAME, " (debug)" if debug else ""))
    r = subprocess.run(args, cwd=HERE)
    if r.returncode != 0:
        print("BUILD FAILED")
        return r.returncode

    exe = os.path.join(out, NAME, NAME + ".exe")
    if not os.path.isfile(exe):
        print("BUILD OK but exe missing at %s" % exe)
        return 1
    size = os.path.getsize(exe) / (1024 * 1024)
    print("\nBuilt: %s  (%.1f MB exe)" % (exe, size))

    # the server script must be present inside the bundle
    bundled = os.path.join(out, NAME, "_internal", "server", "server.py")
    print("server bundled:", "yes" if os.path.isfile(bundled) else "NO - check add-data")
    return 0


if __name__ == "__main__":
    sys.exit(main())
