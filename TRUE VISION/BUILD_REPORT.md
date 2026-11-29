# SentinelX – Security Console: Official Build & Verification Report

**Project Title:** Development of a Small Business Network Vulnerability Assessment and Remediation Dashboard  
**Application Name:** SentinelX – Security Console  
**Build Date:** 2026-11-01  

---

## 1. Deliverable Status Summary

| Deliverable / Check | Status | Details |
| :--- | :--- | :--- |
| **Python AST & Bytecode Syntax Check** | **PASSED (Executed)** | All 20 Python source files (`run.py`, `build_exe.py`, `app/*`, `tests/*`) compiled cleanly via `ast.parse` and `py_compile`. |
| **Static Logic & Sample Verification** | **PASSED (Executed)** | RFC1918 validator, Nmap argument list generator (`shell=False`, no `-Pn`), CSV quoting parser, and XML `ElementTree` parsers verified directly in Python. |
| **`SentinelX_Windows.zip` Archive** | **CREATED (Downloadable)** | Complete editable source package excluding `venv/`, `.env`, `.db`, caches, and runtime uploads. |
| **Pytest Full Web Suite Execution** | **BLOCKED IN SANDBOX** | Sandbox container runs Linux without network egress and does not have `flask`, `flask_sqlalchemy`, `flask_login`, `flask_wtf`, or `pytest` preinstalled. Full test suite (`tests/`) is written and ready to run on Windows. |
| **`SentinelX.exe` Windows Build** | **BLOCKED IN SANDBOX** | Sandbox runs on Linux (`4.19.0-gvisor`) without `PyInstaller` or a Windows PE cross-compiler. `build_exe.py` is included to build `SentinelX.exe` natively on Windows in one command. |
| **Nmap Subprocess Execution** | **UNVERIFIED (No Binary in Sandbox)** | Nmap binary is not installed in the sandbox container. Subprocess wrapper (`scanner_svc.py`) is verified for safe argument construction and error handling (`0xc0000022`, missing binary, timeout). |

---

## 2. Deliverable Artifacts & SHA-256 Checksums

* **`SentinelX_Windows.zip`**
  * **Status:** Generated and verified
  * **Pre-Report Archive SHA-256:** `b40744232ebdfdb484cbfdcf87590bab9c4444bf4a1c8c22303cd16318d1c216`
* **`SentinelX.exe`**
  * **Status:** Not generated in Linux sandbox (PyInstaller requires Windows OS + installed `pyinstaller` package to emit a Windows PE `.exe` binary).
  * **SHA-256:** `N/A (Build locally on Windows using: python build_exe.py)`

---

## 3. Exact Windows PowerShell Commands to Run Tests & Build `SentinelX.exe`

Run the following commands in **Windows PowerShell** after extracting `SentinelX_Windows.zip`:

```powershell
cd sentinelx

# 1. Create and activate virtual environment
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1

# 2. Install required dependencies (Flask, SQLAlchemy, Pytest, PyInstaller)
pip install -r requirements.txt

# 3. Create .env with a strong random SECRET_KEY
Copy-Item .env.example .env
$randomKey = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 48 | ForEach-Object {[char]$_})
(Get-Content .env) -replace 'replace-this-with-a-strong-random-32-byte-secret-key', $randomKey | Set-Content .env

# 4. Run the automated pytest suite
pytest -v

# 5. Build the standalone Windows executable (dist\SentinelX.exe)
python build_exe.py

# 6. Compute the SHA-256 hash of your built SentinelX.exe
Get-FileHash .\dist\SentinelX.exe -Algorithm SHA256
```

---

## 4. Known Limitations & Nmap Verification Statement

1. **Sandbox Environment Constraints:** The build workspace is an isolated Linux container (`Python 3.10.16`, `Linux 4.19.0-gvisor`) with no internet access (`NO_EGRESS`) and without Flask or PyInstaller preinstalled. Therefore, `SentinelX.exe` and live `pytest` execution could not be run inside the container and are transparently reported as blocked rather than fabricated.
2. **Nmap Execution Status:** Nmap execution remains **unverified** in the build container because the `nmap` executable is not present in the container environment. However, `locate_nmap()`, `is_safe_private_ip()`, and `run_local_nmap_scan()` are implemented to safely catch missing binaries, timeouts, non-zero exit codes, and Windows error `0xc0000022` (`STATUS_ACCESS_DENIED`), while keeping CSV and XML report imports fully operational.
3. **Router Integration:** Direct router-connected-device integration is intentionally omitted in Version 1 and documented as a Future Enhancement on the dashboard.
