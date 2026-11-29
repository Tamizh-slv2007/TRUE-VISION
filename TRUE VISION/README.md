# SentinelX – Security Console
**Development of a Small Business Network Vulnerability Assessment and Remediation Dashboard**

SentinelX is a local, offline-capable web console built with Python and Flask that helps small business administrators inventory their authorized private RFC1918 networks, review imported discovery and vulnerability assessment reports, and track remediation workflows.

> **Safety & Validation Notice:** Authorized private-network assessment only. Scanner findings and open ports require validation. SentinelX does not confirm a vulnerability or CVE unless the imported report provides supporting evidence.

---

## 1. Windows PowerShell Installation (Source Development)

Open **Windows PowerShell** inside the extracted `sentinelx` folder and run the following commands step by step:

### Step 1: Create and Activate a Virtual Environment
```powershell
python -m venv venv
```
If PowerShell blocks script activation, temporarily allow scripts for the current PowerShell window only:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```
Then activate the virtual environment:
```powershell
.\venv\Scripts\Activate.ps1
```

### Step 2: Install Dependencies
```powershell
pip install -r requirements.txt
```

### Step 3: Create `.env` from `.env.example`
Copy the template file and generate a strong random `SECRET_KEY`:
```powershell
Copy-Item .env.example .env
$randomKey = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 48 | ForEach-Object {[char]$_})
(Get-Content .env) -replace 'replace-this-with-a-strong-random-32-byte-secret-key', $randomKey | Set-Content .env
```
*(Optional: If Nmap is installed in a custom path, open `.env` in Notepad and set `NMAP_PATH=C:\Program Files (x86)\Nmap\nmap.exe`).*

### Step 4: Initialize the Database
```powershell
flask --app run.py init-db
```

### Step 5: Create the Single Local Administrator Account
You can create the first administrator account either from the terminal:
```powershell
flask --app run.py create-admin
```
Or by starting the server and visiting `http://127.0.0.1:5000/setup` in your web browser. Once the administrator account is created, `/setup` permanently redirects to `/login`.

### Step 6: Run the Source Application
```powershell
python run.py
```
Open your browser and visit: `http://127.0.0.1:5000`

---

## 2. Building & Using the Standalone Windows Executable (`SentinelX.exe`)

### How to Build `SentinelX.exe` on Windows
With your virtual environment activated on a Windows machine, run:
```powershell
python build_exe.py
```
PyInstaller will bundle the Python interpreter, Flask application, templates, static files, and demonstration samples into `dist\SentinelX.exe`.

### How to Run `SentinelX.exe`
1. Double-click `SentinelX.exe` (or run `.\dist\SentinelX.exe` from PowerShell).
2. On first launch, if no `.env` file exists beside `SentinelX.exe`, it automatically generates a local `.env` with a strong cryptographic `SECRET_KEY` and initializes `instance\sentinelx.db`.
3. Your default web browser will automatically open `http://127.0.0.1:5000`.
4. Complete the one-time administrator setup at `/setup`, then sign in.

---

## 3. Importing Assessment Reports

Navigate to **Import & Local Scanner** (`/scanner/import`):
1. **Angry IP Scanner CSV (`.csv`)**: Select *Angry IP Scanner (.csv)* and upload a `.csv` file (or download `sample_angry_ip.csv` from the page).
2. **Nmap XML Report (`.xml`)**: Select *Nmap XML Report (.xml)* and upload an XML output generated with `nmap -oX report.xml` (or use `sample_nmap.xml`).
3. **Greenbone / OpenVAS XML Report (`.xml`)**: Select *Greenbone / OpenVAS XML Report (.xml)* and upload an XML report (or use `sample_openvas.xml`).

All sample files in `sample_reports/` contain strictly fictional demonstration data (`DEMO-REF-001`, `DEMO-REF-002`, `DEMO-REF-003`) and no real CVE identifiers.

---

## 4. Running the Automated Test Suite (`pytest`)

From the project root with your virtual environment activated:
```powershell
pytest -v
```

---

## 5. Linux Compatibility Instructions

SentinelX uses `pathlib` and cross-platform standard libraries so it runs unmodified on Linux:
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env and set a random SECRET_KEY
python3 -c 'import secrets, pathlib; p=pathlib.Path(".env"); p.write_text(p.read_text().replace("replace-this-with-a-strong-random-32-byte-secret-key", secrets.token_hex(32)))'
flask --app run.py init-db
python3 run.py
```

---

## 6. Troubleshooting & Nmap Windows Error `0xc0000022`

* **Nmap Missing or Not Found:**
  Download and install Nmap from the official site (`https://nmap.org/download.html`) or specify its exact location in `.env` via `NMAP_PATH=C:\Program Files (x86)\Nmap\nmap.exe`.
* **Windows Error `0xc0000022` (`STATUS_ACCESS_DENIED`) During Nmap Execution:**
  On Windows, Nmap and its packet capture driver (Npcap) can return error `0xc0000022` if Npcap was installed with *"Restrict Npcap driver's access to Administrators only"* checked, or if endpoint protection blocks non-elevated subprocess execution of `nmap.exe`.
  * **Fix 1:** Reinstall Npcap without administrator-only restriction, or run PowerShell / `SentinelX.exe` as Administrator when performing local Nmap scans.
  * **Fix 2:** Run Nmap externally (`nmap -sn -oX scan.xml 192.168.1.0/24`) and upload `scan.xml` through SentinelX's **Import Center**.
  * **Graceful Fallback:** Even when Nmap is absent or blocked by `0xc0000022`, SentinelX catches the error safely, logs the diagnostic message, and keeps CSV/XML report imports 100% functional.
