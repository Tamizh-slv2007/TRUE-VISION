import subprocess
import sys
import os
from pathlib import Path

def build():
    """Builds SentinelX.exe on Windows using PyInstaller."""
    sep = ";" if os.name == "nt" else ":"
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--onefile",
        "--console",
        "--name", "SentinelX",
        f"--add-data=app/templates{sep}app/templates",
        f"--add-data=app/static{sep}app/static",
        f"--add-data=sample_reports{sep}sample_reports",
        "run.py"
    ]
    print("Running PyInstaller build command:")
    print(" ".join(cmd))
    res = subprocess.run(cmd)
    if res.returncode == 0:
        dist_file = Path("dist") / ("SentinelX.exe" if os.name == "nt" else "SentinelX")
        print(f"Build succeeded! Output located at: {dist_file.resolve()}")
    else:
        print("PyInstaller build failed.", file=sys.stderr)
        sys.exit(res.returncode)

if __name__ == "__main__":
    build()
