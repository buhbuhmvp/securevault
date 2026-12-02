#!/usr/bin/env python3
"""
SecureVault launcher — one exe that starts the sync server and the desktop vault.

WHY A LAUNCHER, NOT TWO SHORTCUTS
    The desktop vault is useless without the sync server: sync push/pull, the
    Chrome extension and the Android app all talk to it. Starting them from two
    separate shortcuts means the server is routinely left down, and every client
    then reports a misleading error ("cannot connect" from the app, "Set salt"
    from the extension). One launcher makes the pair a single action.

BEHAVIOUR
    * starts the sync server in a child process, health-checks /api/health until
      it answers (or times out), and only then opens the vault
    * if a server is ALREADY listening on the port, it reuses it instead of
      starting a second one - a second bind raises WinError 10048 and the user
      sees a crash on a healthy system
    * when the vault window closes, the server it started is stopped again
      (a server left running becomes a forgotten open port)
    * every step is logged to %LOCALAPPDATA%\\SecureVault\\launcher.log so a
      silent failure is diagnosable

FLAGS
    --server-only   start the server and wait (no vault window)
    --vault-only    open the vault assuming the server is already up
    --port N        server port (default 5000)
    --no-stop       leave the server running after the vault closes
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

APP_NAME = "SecureVault"
DEFAULT_PORT = 5000
HEALTH_TIMEOUT_S = 25


def app_dir() -> str:
    """Directory containing the source files (or the bundled exe)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def data_dir() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    d = os.path.join(base, APP_NAME)
    os.makedirs(d, exist_ok=True)
    return d


LOG_PATH = os.path.join(data_dir(), "launcher.log")


def log(msg: str) -> None:
    line = "%s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass
    if os.environ.get("SV_LAUNCHER_VERBOSE"):
        print(line, flush=True)


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.6) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def healthy(port: int) -> bool:
    try:
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/api/health" % port, timeout=2) as r:
            body = json.loads(r.read() or b"{}")
            return r.status == 200 and body.get("status") == "ok"
    except (urllib.error.URLError, ValueError, OSError):
        return False


def find_server_script() -> str | None:
    here = app_dir()
    for rel in ("server/server.py", "server.py"):
        p = os.path.join(here, rel)
        if os.path.isfile(p):
            return p
    # PyInstaller onedir layout
    p = os.path.join(getattr(sys, "_MEIPASS", ""), "server", "server.py")
    return p if os.path.isfile(p) else None


def start_server(port: int) -> subprocess.Popen | None:
    script = find_server_script()
    if not script:
        log("ERROR: server.py not found next to the launcher")
        return None

    env = dict(os.environ)
    env["SV_PORT"] = str(port)
    env["SV_DB"] = os.path.join(data_dir(), "sync_server.db")
    env["PYTHONUNBUFFERED"] = "1"
    env.setdefault("SV_HOST", "0.0.0.0")

    log("starting server: %s (port %s)" % (script, port))

    # FROZEN BUILD TRAP: sys.executable is SecureVault.exe, not python.exe, so
    # `[sys.executable, script]` relaunches the LAUNCHER instead of running the
    # server - each copy spawns another and none of them binds a port. The
    # frozen exe therefore runs the server in-process behind an internal flag.
    if getattr(sys, "frozen", False):
        proc = subprocess.Popen(
            [sys.executable, "--sv-run-server", "--port", str(port)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,  # type: ignore[attr-defined]
        )
        return proc

    creationflags = 0
    if os.name == "nt":
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
    try:
        proc = subprocess.Popen(
            [sys.executable, script],
            cwd=os.path.dirname(script) or ".",
            env=env,
            creationflags=creationflags,
        )
    except OSError as e:
        log("ERROR starting server: %s: %s" % (type(e).__name__, e))
        return None
    return proc


def wait_for_health(port: int, timeout: float = HEALTH_TIMEOUT_S) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if healthy(port):
            return True
        time.sleep(0.4)
    return False


def stop_server(proc: subprocess.Popen | None) -> None:
    if not proc or proc.poll() is not None:
        return
    log("stopping server pid=%s" % proc.pid)
    try:
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
    except OSError as e:
        log("stop failed: %s" % e)


def run_vault() -> int:
    """Import and run the desktop vault in THIS process so the GUI owns the loop."""
    here = app_dir()
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import vault as V  # noqa: N813 - module name is historical
    except ImportError as e:
        log("ERROR importing vault: %s" % e)
        _msgbox("SecureVault", "Could not load the vault module:\n%s" % e)
        return 1
    try:
        V.main()
    except SystemExit as e:
        return int(e.code or 0)
    return 0


def _msgbox(title: str, text: str) -> None:
    try:
        from PyQt5.QtWidgets import QApplication, QMessageBox
        app = QApplication.instance() or QApplication(sys.argv)
        QMessageBox.critical(None, title, text)
        del app
    except Exception:
        print("%s: %s" % (title, text), file=sys.stderr)


def run_server_inprocess(port: int) -> int:
    """Run the Flask sync server inside THIS process.

    Used by the frozen exe as its child (--sv-run-server). Importing server.py
    works because PyInstaller bundles it as data, and we load it by path so the
    module name cannot collide with anything else in the bundle.
    """
    import importlib.util

    script = find_server_script()
    if not script:
        log("ERROR: server.py not found in bundle")
        return 1

    os.environ["SV_PORT"] = str(port)
    os.environ["SV_DB"] = os.path.join(data_dir(), "sync_server.db")
    os.environ.setdefault("SV_HOST", "0.0.0.0")

    spec = importlib.util.spec_from_file_location("sv_server", script)
    if spec is None or spec.loader is None:
        log("ERROR: cannot load %s" % script)
        return 1
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    log("in-process server listening on 0.0.0.0:%s" % port)
    try:
        mod.app.run(host=os.environ["SV_HOST"], port=port, debug=False,
                    use_reloader=False, threaded=True)
    except SystemExit:
        pass
    except Exception as e:  # noqa: BLE001 - must be logged, never silent
        log("ERROR in-process server: %s: %s" % (type(e).__name__, e))
        return 1
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--server-only", action="store_true")
    ap.add_argument("--vault-only", action="store_true")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--no-stop", action="store_true")
    ap.add_argument("--sv-run-server", action="store_true", help=argparse.SUPPRESS)
    args, _unknown = ap.parse_known_args(argv or sys.argv[1:])

    # Internal entry point used by the frozen exe. Must be checked FIRST so the
    # child never reaches the launcher logic and re-spawns itself.
    if args.sv_run_server:
        return run_server_inprocess(args.port)

    port = args.port
    log("launcher start (frozen=%s, port=%s)" % (getattr(sys, "frozen", False), port))

    # Reuse an existing server rather than fighting it for the socket.
    already_up = healthy(port)
    if already_up:
        log("server already healthy on %s - reusing" % port)
    elif port_open(port):
        log("port %s is open but not answering /api/health - assuming another app" % port)
        _msgbox("SecureVault",
                "Port %d is already in use by something that is not SecureVault.\n\n"
                "Close it, or launch with --port <other>." % port)
        return 1

    proc = None
    if not args.vault_only and not already_up:
        proc = start_server(port)
        if proc is None:
            log("server failed to start")
            if not args.server_only:
                _msgbox("SecureVault", "The sync server could not be started.\n\n"
                        "See %s" % LOG_PATH)
                return 1
        elif wait_for_health(port):
            log("server healthy on %s" % port)
        else:
            log("server did not become healthy within %ss" % HEALTH_TIMEOUT_S)
            if not args.server_only:
                _msgbox("SecureVault",
                        "The sync server did not start within %d seconds.\n\n"
                        "See %s" % (HEALTH_TIMEOUT_S, LOG_PATH))
                stop_server(proc)
                return 1

    if args.server_only:
        log("server-only mode; press Ctrl+C to stop")
        try:
            while True:
                time.sleep(1)
                if proc and proc.poll() is not None:
                    log("server exited with code %s" % proc.returncode)
                    return proc.returncode or 1
        except KeyboardInterrupt:
            pass
        finally:
            stop_server(proc)
        return 0

    try:
        return run_vault()
    finally:
        if proc and not args.no_stop:
            stop_server(proc)
        log("launcher exit")


if __name__ == "__main__":
    sys.exit(main())
