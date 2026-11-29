import uuid
from pathlib import Path
from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app, send_from_directory, abort
from flask_login import login_required
from werkzeug.utils import secure_filename
from app.forms import ImportReportForm, NmapScanForm
from app.services.parser import parse_and_store_report, ALLOWED_EXTENSIONS
from app.services.scanner_svc import run_local_nmap_scan
from app.models import ImportReport

bp = Blueprint('scanner', __name__, url_prefix='/scanner')

@bp.route('/import', methods=['GET', 'POST'])
@login_required
def import_center():
    form = ImportReportForm()
    scan_form = NmapScanForm()
    
    if form.validate_on_submit():
        uploaded_file = form.report_file.data
        report_type = form.report_type.data
        orig_name = secure_filename(uploaded_file.filename or 'report')
        ext = Path(orig_name).suffix.lower()

        if ext not in ALLOWED_EXTENSIONS:
            flash('Invalid file extension. Only .csv and .xml files are accepted.', 'danger')
            return redirect(url_for('scanner.import_center'))

        unique_name = f"{uuid.uuid4().hex[:8]}_{orig_name}"
        upload_dir = Path(current_app.config['UPLOAD_FOLDER'])
        upload_dir.mkdir(parents=True, exist_ok=True)
        dest_path = upload_dir / unique_name
        uploaded_file.save(str(dest_path))

        ok, msg = parse_and_store_report(str(dest_path), orig_name, report_type)
        flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('scanner.import_center'))

    reports = ImportReport.query.order_by(ImportReport.import_time.desc()).limit(25).all()
    return render_template('scanner/import.html', form=form, scan_form=scan_form, reports=reports)

@bp.route('/run-scan', methods=['POST'])
@login_required
def run_scan():
    scan_form = NmapScanForm()
    if scan_form.validate_on_submit():
        target = scan_form.target_range.data.strip()
        preset = scan_form.scan_preset.data
        upload_dir = current_app.config['UPLOAD_FOLDER']
        
        ok, msg = run_local_nmap_scan(target, preset, upload_dir)
        flash(msg, 'success' if ok else 'danger')
    else:
        for field_name, err_list in scan_form.errors.items():
            for err in err_list:
                flash(f"Scan validation error ({field_name}): {err}", 'danger')
                
    return redirect(url_for('scanner.import_center'))

@bp.route('/sample/<path:filename>')
@login_required
def download_sample(filename):
    safe_name = secure_filename(filename)
    if safe_name not in ('sample_angry_ip.csv', 'sample_nmap.xml', 'sample_openvas.xml'):
        abort(404)
    sample_dir = Path(current_app.config['SAMPLE_FOLDER'])
    return send_from_directory(str(sample_dir), safe_name, as_attachment=True)
