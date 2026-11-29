import os
import pytest
from pathlib import Path
from werkzeug.security import generate_password_hash
from app import create_app, db
from app.models import User

@pytest.fixture
def app(tmp_path):
    db_file = tmp_path / "test_sentinelx.db"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)

    test_app = create_app({
        "TESTING": True,
        "SECRET_KEY": "pytest-isolated-temporary-secret-key",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
        "UPLOAD_FOLDER": str(upload_dir),
        "WTF_CSRF_ENABLED": False
    })

    with test_app.app_context():
        db.create_all()
        yield test_app
        db.session.remove()
        db.drop_all()

@pytest.fixture
def client(app):
    return app.test_client()

@pytest.fixture
def auth_client(app, client):
    with app.app_context():
        if not User.query.first():
            admin = User(username="admin", password_hash=generate_password_hash("StrongPass123!"))
            db.session.add(admin)
            db.session.commit()
    client.post("/login", data={"username": "admin", "password": "StrongPass123!"}, follow_redirects=True)
    return client
