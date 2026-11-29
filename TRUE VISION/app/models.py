from datetime import datetime
from flask_login import UserMixin
from app import db

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Asset(db.Model):
    __tablename__ = 'assets'
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), nullable=False)
    mac_address = db.Column(db.String(32), nullable=True, default='')
    hostname = db.Column(db.String(255), nullable=True, default='')
    vendor = db.Column(db.String(255), nullable=True, default='')
    status = db.Column(db.String(32), nullable=False, default='up')
    source = db.Column(db.String(64), nullable=False, default='Manual')
    import_date = db.Column(db.DateTime, default=datetime.utcnow)
    
    ports = db.relationship('PortObservation', backref='asset', cascade='all, delete-orphan', lazy=True)
    findings = db.relationship('Finding', backref='asset', cascade='all, delete-orphan', lazy=True)

    __table_args__ = (
        db.UniqueConstraint('ip_address', 'mac_address', name='uq_asset_ip_mac'),
    )

class PortObservation(db.Model):
    __tablename__ = 'port_observations'
    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey('assets.id'), nullable=False)
    port = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(16), nullable=False, default='tcp')
    state = db.Column(db.String(32), nullable=False, default='open')
    service = db.Column(db.String(64), nullable=True, default='')
    banner = db.Column(db.Text, nullable=True, default='')
    observed_at = db.Column(db.DateTime, default=datetime.utcnow)

class ImportReport(db.Model):
    __tablename__ = 'import_reports'
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    source_type = db.Column(db.String(64), nullable=False)
    import_time = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(32), nullable=False, default='Success')
    error_message = db.Column(db.Text, nullable=True, default='')

class Finding(db.Model):
    __tablename__ = 'findings'
    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey('assets.id'), nullable=True)
    host_identifier = db.Column(db.String(128), nullable=False)
    port = db.Column(db.Integer, nullable=True)
    service = db.Column(db.String(64), nullable=True, default='')
    title = db.Column(db.String(255), nullable=False)
    severity = db.Column(db.String(32), nullable=False, default='Info')
    reference_id = db.Column(db.String(255), nullable=True, default='')
    score = db.Column(db.Float, nullable=True, default=0.0)
    description = db.Column(db.Text, nullable=True, default='')
    solution = db.Column(db.Text, nullable=True, default='')
    source_report = db.Column(db.String(128), nullable=False)
    
    status_state = db.Column(db.String(32), nullable=False, default='New')
    due_date = db.Column(db.Date, nullable=True)
    resolved_date = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    notes = db.relationship('RemediationNote', backref='finding', cascade='all, delete-orphan', lazy=True)

class RemediationNote(db.Model):
    __tablename__ = 'remediation_notes'
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey('findings.id'), nullable=False)
    author = db.Column(db.String(64), nullable=False)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class ActivityLog(db.Model):
    __tablename__ = 'activity_logs'
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(128), nullable=False)
    details = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
