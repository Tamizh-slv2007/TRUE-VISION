from datetime import datetime
from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user
from app import db
from app.models import Finding, Asset, RemediationNote, ActivityLog
from app.forms import RemediationUpdateForm

bp = Blueprint('findings', __name__, url_prefix='/findings')

@bp.route('/')
@login_required
def list_findings():
    severity_filter = request.args.get('severity', '').strip()
    status_filter = request.args.get('status', '').strip()
    asset_filter = request.args.get('asset', '').strip()
    source_filter = request.args.get('source', '').strip()
    date_filter = request.args.get('date', '').strip()
    search_q = request.args.get('q', '').strip()

    query = Finding.query

    if severity_filter:
        query = query.filter_by(severity=severity_filter)
    if status_filter:
        query = query.filter_by(status_state=status_filter)
    if asset_filter:
        if asset_filter.isdigit():
            query = query.filter_by(asset_id=int(asset_filter))
        else:
            query = query.filter(Finding.host_identifier.ilike(f"%{asset_filter}%"))
    if source_filter:
        query = query.filter_by(source_report=source_filter)
    if date_filter:
        try:
            target_date = datetime.strptime(date_filter, '%Y-%m-%d').date()
            start_dt = datetime.combine(target_date, datetime.min.time())
            end_dt = datetime.combine(target_date, datetime.max.time())
            query = query.filter(Finding.created_at.between(start_dt, end_dt))
        except ValueError:
            pass
    if search_q:
        like_pat = f"%{search_q}%"
        query = query.filter(
            (Finding.title.ilike(like_pat)) |
            (Finding.host_identifier.ilike(like_pat)) |
            (Finding.reference_id.ilike(like_pat)) |
            (Finding.service.ilike(like_pat))
        )

    findings = query.order_by(Finding.id.desc()).all()
    sources = [r[0] for r in db.session.query(Finding.source_report).distinct().all() if r[0]]
    assets = Asset.query.order_by(Asset.ip_address.asc()).all()

    return render_template(
        'findings/list.html',
        findings=findings,
        severity_filter=severity_filter,
        status_filter=status_filter,
        asset_filter=asset_filter,
        source_filter=source_filter,
        date_filter=date_filter,
        search_q=search_q,
        sources=sources,
        assets=assets
    )

@bp.route('/<int:finding_id>', methods=['GET', 'POST'])
@login_required
def detail(finding_id):
    finding = db.get_or_404(Finding, finding_id)
    form = RemediationUpdateForm()

    if request.method == 'GET':
        form.status_state.data = finding.status_state
        form.due_date.data = finding.due_date

    if form.validate_on_submit():
        finding.status_state = form.status_state.data
        finding.due_date = form.due_date.data
        
        if finding.status_state == 'Resolved':
            if not finding.resolved_date:
                finding.resolved_date = datetime.utcnow()
        else:
            finding.resolved_date = None

        note_text = (form.note_content.data or '').strip()
        if note_text:
            db.session.add(RemediationNote(
                finding_id=finding.id,
                author=current_user.username,
                content=note_text
            ))

        db.session.add(ActivityLog(
            action="Remediation Update",
            details=f"Finding #{finding.id} ('{finding.title}') updated to '{finding.status_state}'."
        ))
        db.session.commit()
        flash('Remediation status and notes saved.', 'success')
        return redirect(url_for('findings.detail', finding_id=finding.id))

    return render_template('findings/detail.html', finding=finding, form=form)
