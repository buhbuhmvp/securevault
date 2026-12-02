@echo off
REM SecureVault launcher shortcut for the built exe.
REM   SecureVault.cmd              start server + vault
REM   SecureVault.cmd --server-only   server only, no GUI
REM   SecureVault.cmd --port 5001     alternate port
set "EXE=%~dp0dist\SecureVault\SecureVault.exe"
if not exist "%EXE%" (
  echo SecureVault.exe not found.
  echo Build it first:  python build_exe.py
  pause
  exit /b 1
)
start "" "%EXE%" %*
