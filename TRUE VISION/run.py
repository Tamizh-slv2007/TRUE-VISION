import os
import sys
import getpass
import webbrowser
from threading import Timer
from pathlib import Path
from werkzeug.security import generate_password_hash
from app import create_app, db
from app.models import User

def ensure_env_for_frozen():
    """When running as a bundled PyInstaller EXE, auto-create a local .env if missing so startup succeeds safely."""
    if getattr(sys, 'frozen', False):
        exe_dir = Path(sys.executable).parent
        env_file = exe_dir / '.env'
        if not env_file.exists():
            import secrets
            generated_key = secrets.token_hex(32)
            env_file.write_text(f"SECRET_KEY={generated_key}\nNMAP_PATH=\n", encoding="utf-8")
        from dotenv import load_dotenv
        load_dotenv(env_file)

ensure_env_for_frozen()
app = create_app()

@app.cli.command("init-db")
def init_db():
    """Initialize the database tables."""
    db.create_all()
    print("Database initialized successfully.")

@app.cli.command("create-admin")
def create_admin():
    """Create the single local administrator account from the CLI."""
    db.create_all()
    if User.query.first():
        print("Error: An administrator account already exists. SentinelX allows only one admin.")
        sys.exit(1)
    
    username = input("Enter admin username: ").strip()
    if not username or len(username) < 2:
        print("Error: Username must be at least 2 characters.")
        sys.exit(1)
        
    password = getpass.getpass("Enter secure password (min 6 characters): ")
    if len(password) < 6:
        print("Error: Password must be at least 6 characters.")
        sys.exit(1)
        
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("Error: Passwords do not match.")
        sys.exit(1)

    admin = User(username=username, password_hash=generate_password_hash(password))
    db.session.add(admin)
    db.session.commit()
    print(f"Administrator account '{username}' created successfully.")

def open_browser():
    webbrowser.open_new("http://127.0.0.1:5000")

if __name__ == '__main__':
    try:
        with app.app_context():
            db.create_all()
        if getattr(sys, 'frozen', False) or os.environ.get("SENTINELX_OPEN_BROWSER") == "1":
            Timer(1.2, open_browser).start()
        print("Starting SentinelX Security Console at http://127.0.0.1:5000 ...")
        app.run(host='127.0.0.1', port=5000, debug=False)
    except Exception as exc:
        print(f"CRITICAL STARTUP ERROR: {exc}", file=sys.stderr)
        if getattr(sys, 'frozen', False):
            input("Press Enter to exit...")
        sys.exit(1)
