import os
import sys
from pathlib import Path
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from dotenv import load_dotenv

load_dotenv()

db = SQLAlchemy()
login_manager = LoginManager()
login_manager.login_view = 'auth.login'
login_manager.login_message_category = 'warning'

def get_base_dir() -> Path:
    if getattr(sys, 'frozen', False):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent.parent

def get_runtime_dir() -> Path:
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent

def create_app(test_config=None):
    base_dir = get_base_dir()
    runtime_dir = get_runtime_dir()
    instance_dir = runtime_dir / 'instance'
    upload_dir = runtime_dir / 'uploads'

    app = Flask(
        __name__,
        instance_path=str(instance_dir),
        instance_relative_config=True,
        template_folder=str(base_dir / 'app' / 'templates'),
        static_folder=str(base_dir / 'app' / 'static')
    )
    
    db_path = instance_dir / 'sentinelx.db'
    
    app.config.from_mapping(
        SECRET_KEY=os.environ.get('SECRET_KEY'),
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{db_path}",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        UPLOAD_FOLDER=str(upload_dir),
        SAMPLE_FOLDER=str(base_dir / 'sample_reports'),
        MAX_CONTENT_LENGTH=16 * 1024 * 1024  # 16 MB max upload size
    )

    if test_config:
        app.config.update(test_config)
    else:
        secret = app.config.get('SECRET_KEY')
        if not secret or secret.strip() == '' or secret == 'replace-this-with-a-strong-random-32-byte-secret-key':
            raise RuntimeError(
                "CRITICAL: A valid SECRET_KEY environment variable is required in .env for normal execution."
            )

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    Path(app.config['UPLOAD_FOLDER']).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)

    from app.models import User

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    from app.routes.auth import bp as auth_bp
    from app.routes.dashboard import bp as dashboard_bp
    from app.routes.assets import bp as assets_bp
    from app.routes.findings import bp as findings_bp
    from app.routes.scanner import bp as scanner_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(assets_bp)
    app.register_blueprint(findings_bp)
    app.register_blueprint(scanner_bp)

    return app
