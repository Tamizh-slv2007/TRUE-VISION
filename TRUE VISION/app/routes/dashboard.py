from flask import Blueprint, render_template
from flask_login import login_required
from app.models import Asset, Finding, ImportReport, ActivityLog

bp = Blueprint('dashboard', __name__)

@bp.route('/')
@login_required
def index():
    total_assets = Asset.query.count()
    active_assets = Asset.query.filter_by(status='up').count()
    
    severity_counts = {
        'Critical': Finding.query.filter_by(severity='Critical').count(),
        'High': Finding.query.filter_by(severity='High').count(),
        'Medium': Finding.query.filter_by(severity='Medium').count(),
        'Low': Finding.query.filter_by(severity='Low').count(),
        'Info': Finding.query.filter_by(severity='Info').count(),
    }
    
    open_remediations = Finding.query.filter(
        Finding.status_state.in_(['New', 'Reviewing', 'In Progress'])
    ).count()
    
    recent_reports = ImportReport.query.order_by(ImportReport.import_time.desc()).limit(6).all()
    recent_activities = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(8).all()

    return render_template(
        'dashboard/index.html',
        total_assets=total_assets,
        active_assets=active_assets,
        severity_counts=severity_counts,
        open_remediations=open_remediations,
        recent_reports=recent_reports,
        recent_activities=recent_activities
    )
