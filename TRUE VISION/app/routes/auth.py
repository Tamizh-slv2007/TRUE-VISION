from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from app import db
from app.models import User, ActivityLog
from app.forms import LoginForm, SetupAdminForm

bp = Blueprint('auth', __name__)

@bp.route('/setup', methods=['GET', 'POST'])
def setup():
    if User.query.first():
        flash('Administrator account is already configured. Please sign in.', 'info')
        return redirect(url_for('auth.login'))
        
    form = SetupAdminForm()
    if form.validate_on_submit():
        if User.query.first():
            flash('Administrator account already exists.', 'warning')
            return redirect(url_for('auth.login'))
        hashed_pw = generate_password_hash(form.password.data)
        admin = User(username=form.username.data.strip(), password_hash=hashed_pw)
        db.session.add(admin)
        db.session.add(ActivityLog(
            action="Admin Setup",
            details=f"Initial administrator account '{admin.username}' configured."
        ))
        db.session.commit()
        flash('Administrator account initialized. Please sign in.', 'success')
        return redirect(url_for('auth.login'))
        
    return render_template('auth/setup.html', form=form)

@bp.route('/login', methods=['GET', 'POST'])
def login():
    if not User.query.first():
        return redirect(url_for('auth.setup'))
        
    if current_user.is_authenticated:
        return redirect(url_for('dashboard.index'))
        
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data.strip()).first()
        if user and check_password_hash(user.password_hash, form.password.data):
            login_user(user)
            db.session.add(ActivityLog(
                action="User Login",
                details=f"Administrator '{user.username}' signed in."
            ))
            db.session.commit()
            flash(f'Signed in as {user.username}.', 'success')
            next_page = request.args.get('next')
            if next_page and next_page.startswith('/'):
                return redirect(next_page)
            return redirect(url_for('dashboard.index'))
        flash('Invalid username or password.', 'danger')
            
    return render_template('auth/login.html', form=form)

@bp.route('/logout')
@login_required
def logout():
    db.session.add(ActivityLog(
        action="User Logout",
        details=f"Administrator '{current_user.username}' signed out."
    ))
    db.session.commit()
    logout_user()
    flash('You have been signed out.', 'info')
    return redirect(url_for('auth.login'))
