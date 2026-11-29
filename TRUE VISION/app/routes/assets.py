from flask import Blueprint, render_template, request
from flask_login import login_required
from app import db
from app.models import Asset

bp = Blueprint('assets', __name__, url_prefix='/assets')

@bp.route('/')
@login_required
def list_assets():
    search_q = request.args.get('q', '').strip()
    status_filter = request.args.get('status', '').strip()
    source_filter = request.args.get('source', '').strip()

    query = Asset.query
    if search_q:
        like_pat = f"%{search_q}%"
        query = query.filter(
            (Asset.ip_address.ilike(like_pat)) |
            (Asset.hostname.ilike(like_pat)) |
            (Asset.mac_address.ilike(like_pat)) |
            (Asset.vendor.ilike(like_pat))
        )
    if status_filter:
        query = query.filter_by(status=status_filter)
    if source_filter:
        query = query.filter_by(source=source_filter)

    assets = query.order_by(Asset.ip_address.asc()).all()
    sources = [r[0] for r in db.session.query(Asset.source).distinct().all() if r[0]]

    return render_template(
        'assets/list.html',
        assets=assets,
        search_q=search_q,
        status_filter=status_filter,
        source_filter=source_filter,
        sources=sources
    )

@bp.route('/<int:asset_id>')
@login_required
def detail(asset_id):
    asset = db.get_or_404(Asset, asset_id)
    return render_template('assets/detail.html', asset=asset)
