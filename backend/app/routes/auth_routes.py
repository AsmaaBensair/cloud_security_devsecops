# routes/auth_routes.py
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify, session, send_file
from flask_login import login_user, logout_user, login_required, current_user
from marshmallow import ValidationError
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os
from datetime import datetime, timedelta
import hashlib
import json
from io import BytesIO

from app.database import db
from app.models import User, UserSession, UserActivity, ActivityLog, AWSConfig, AzureConfig, GCPConfig
from app.auth import create_jwt_token
from app.schemas import RegisterSchema, LoginSchema
from app.forms import LoginForm, RegisterForm

auth_bp = Blueprint('auth', __name__)

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# ============ AUTHENTICATION ROUTES ============

@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        try:
            # Check if user exists
            existing_user = User.query.filter_by(email=form.email.data).first()
            if existing_user:
                flash('Email already registered', 'danger')
                return redirect(url_for('auth.register'))

            # Get cloud provider from form (changed from 'deployment_type' to 'cloud_provider')
            cloud_provider = form.cloud_provider.data if hasattr(form, 'cloud_provider') else 'aws'
            
            # Create new user
            new_user = User(
                name=form.name.data,
                email=form.email.data,
                password_hash=generate_password_hash(form.password.data),
                company=form.company.data if hasattr(form, 'company') and form.company.data else None,
                phone=form.phone.data if hasattr(form, 'phone') and form.phone.data else None,
                provider=cloud_provider,  # Changed from 'deployment_type' to 'provider'
                timezone='UTC+00:00',
                role='user',
                email_verified=False,
                two_factor_enabled=False,
                email_notifications=True,
                language='en',
                date_format='MM/DD/YYYY',
                is_active=True,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow()
            )
            db.session.add(new_user)
            db.session.flush()

            # Log activity using ActivityLog instead of UserActivity
            activity = ActivityLog(
                user_id=new_user.id,
                activity_type='registration',
                title='User Registration',
                description=f'User registered successfully with {cloud_provider} provider',
                ip_address=request.remote_addr,
                user_agent=request.user_agent.string if request.user_agent else None,
                log_metadata={'provider': cloud_provider},
                timestamp=datetime.utcnow()
            )
            db.session.add(activity)

            # Create provider-specific config based on selection (directly linked to user)
            if cloud_provider == 'aws':
                aws_config = AWSConfig(
                    user_id=new_user.id,
                    account_name=f"AWS Account - {new_user.name}",
                    default_region='us-east-1',
                    connection_status='pending',
                    is_configured=False,
                    is_active=True,
                    created_at=datetime.utcnow(),
                    updated_at=datetime.utcnow()
                )
                db.session.add(aws_config)
                
            elif cloud_provider == 'azure':
                azure_config = AzureConfig(
                    user_id=new_user.id,
                    account_name=f"Azure Account - {new_user.name}",
                    connection_status='pending',
                    is_configured=False,
                    is_active=True,
                    created_at=datetime.utcnow(),
                    updated_at=datetime.utcnow()
                )
                db.session.add(azure_config)
                
            elif cloud_provider == 'gcp':
                gcp_config = GCPConfig(
                    user_id=new_user.id,
                    account_name=f"GCP Account - {new_user.name}",
                    connection_status='pending',
                    is_configured=False,
                    is_active=True,
                    created_at=datetime.utcnow(),
                    updated_at=datetime.utcnow()
                )
                db.session.add(gcp_config)

            db.session.commit()

            flash('Registration successful! Please login to configure your cloud account.', 'success')
            return redirect(url_for('auth.login'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'Error during registration: {str(e)}', 'danger')
            return redirect(url_for('auth.register'))

    return render_template('register.html', form=form)


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()

    # ---------- GET ----------
    if request.method == 'GET':
        return render_template('login.html', form=form)

    # ---------- POST ----------
    if not form.validate_on_submit():
        flash('Invalid form data', 'danger')
        return render_template('login.html', form=form)

    try:
        # Find user
        user = User.query.filter_by(email=form.email.data).first()

        if not user or not check_password_hash(user.password_hash, form.password.data):
            flash('Invalid email or password', 'danger')
            return render_template('login.html', form=form)

        # Check if user is active
        if not user.is_active:
            flash('Your account has been deactivated. Please contact support.', 'danger')
            return render_template('login.html', form=form)

        # Update last login
        user.last_login = datetime.utcnow()
        user.updated_at = datetime.utcnow()

        # Create user session
        session_record = UserSession(
            user_id=user.id,
            session_id=os.urandom(16).hex(),
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
            device_type=get_device_type(request.user_agent.string if request.user_agent else ''),
            location=get_location_from_ip(request.remote_addr),
            is_active=True,
            created_at=datetime.utcnow(),
            last_activity=datetime.utcnow(),
            expires_at=datetime.utcnow() + timedelta(days=7)
        )
        db.session.add(session_record)

        # Log login activity using ActivityLog
        activity = ActivityLog(
            user_id=user.id,
            activity_type='login',
            title='User Login',
            description='User logged in successfully',
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
            log_metadata={'session_id': session_record.session_id},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)

        db.session.commit()

        # Flask-Login
        login_user(user, remember=form.remember.data)

        # JWT token
        token = create_jwt_token(user.id, user.email)
        session['jwt_token'] = token

        # Check if cloud account is configured based on provider
        is_configured = False
        
        if user.provider == 'aws' and user.aws_config:
            is_configured = user.aws_config.is_configured
        elif user.provider == 'azure' and user.azure_config:
            is_configured = user.azure_config.is_configured
        elif user.provider == 'gcp' and user.gcp_config:
            is_configured = user.gcp_config.is_configured
        
        if not is_configured:
            # Redirect to appropriate setup page based on provider
            flash('Please complete your cloud setup to start monitoring.', 'info')
            if user.provider == 'aws':
                return redirect(url_for('cloud.setup_aws'))
            elif user.provider == 'azure':
                return redirect(url_for('cloud.setup_azure'))
            elif user.provider == 'gcp':
                return redirect(url_for('cloud.setup_gcp'))
            else:
                # If no provider set, go to provider selection
                return redirect(url_for('cloud.setup'))
        
        # Otherwise, go to dashboard
        flash('Login successful!', 'success')
        return redirect(url_for('dashboard.dashboard'))

    except Exception as e:
        db.session.rollback()
        flash(f'Error during login: {str(e)}', 'danger')
        return render_template('login.html', form=form)


@auth_bp.route('/logout')
@login_required
def logout():
    # Log logout activity using ActivityLog
    activity = ActivityLog(
        user_id=current_user.id,
        activity_type='logout',
        title='User Logout',
        description='User logged out',
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
        timestamp=datetime.utcnow()
    )
    db.session.add(activity)
    
    # Mark current session as inactive
    if current_user.sessions:
        for session_record in current_user.sessions:
            if session_record.is_active:
                session_record.is_active = False
                session_record.last_activity = datetime.utcnow()
                break
    
    db.session.commit()

    # Logout user
    logout_user()

    # Clear JWT/session
    session.clear()

    # Also revoke "remember me" cookie
    response = redirect(url_for('auth.login'))
    response.delete_cookie('remember_token')

    flash('You have been logged out', 'info')
    return response

# ============ PROFILE MANAGEMENT ROUTES ============

@auth_bp.route('/upload-profile-picture', methods=['POST'])
@login_required
def upload_profile_picture():
    if 'profile_picture' not in request.files:
        return jsonify({'success': False, 'error': 'No file uploaded'}), 400
    
    file = request.files['profile_picture']
    if file.filename == '':
        return jsonify({'success': False, 'error': 'No file selected'}), 400
    
    if file and allowed_file(file.filename):
        # Generate secure filename
        filename_hash = hashlib.md5(f"{current_user.id}{datetime.utcnow().timestamp()}".encode()).hexdigest()
        extension = file.filename.rsplit('.', 1)[1].lower()
        filename = f"{filename_hash}.{extension}"
        
        # Create upload folder if it doesn't exist
        upload_folder = 'static/uploads/profile_pictures'
        os.makedirs(upload_folder, exist_ok=True)
        
        file_path = os.path.join(upload_folder, filename)
        file.save(file_path)
        
        # Delete old picture if exists
        if current_user.profile_picture:
            old_file_path = os.path.join(upload_folder, current_user.profile_picture)
            if os.path.exists(old_file_path):
                os.remove(old_file_path)
        
        # Update user
        current_user.profile_picture = filename
        current_user.updated_at = datetime.utcnow()
        
        # Log activity using ActivityLog
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='profile_update',
            title='Profile Picture Updated',
            description='Profile picture updated',
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
            log_metadata={'action': 'upload_profile_picture', 'filename': filename},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        
        db.session.commit()
        
        return jsonify({
            'success': True,
            'filename': filename,
            'message': 'Profile picture updated successfully'
        })
    
    return jsonify({'success': False, 'error': 'Invalid file type'}), 400

@auth_bp.route('/change-password', methods=['POST'])
@login_required
def change_password():
    data = request.get_json()
    current_password = data.get('current_password')
    new_password = data.get('new_password')
    confirm_password = data.get('confirm_password')
    
    # Validation
    if not current_password or not new_password or not confirm_password:
        return jsonify({'success': False, 'error': 'All fields are required'}), 400
    
    if new_password != confirm_password:
        return jsonify({'success': False, 'error': 'New passwords do not match'}), 400
    
    if len(new_password) < 8:
        return jsonify({'success': False, 'error': 'Password must be at least 8 characters'}), 400
    
    # Check current password
    if not check_password_hash(current_user.password_hash, current_password):
        return jsonify({'success': False, 'error': 'Current password is incorrect'}), 400
    
    # Change password
    current_user.password_hash = generate_password_hash(new_password)
    current_user.password_changed_at = datetime.utcnow()
    current_user.updated_at = datetime.utcnow()
    
    # Log activity using ActivityLog
    activity = ActivityLog(
        user_id=current_user.id,
        activity_type='security',
        title='Password Changed',
        description='User changed password',
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
        log_metadata={'action': 'change_password'},
        timestamp=datetime.utcnow()
    )
    db.session.add(activity)
    
    db.session.commit()
    
    return jsonify({'success': True, 'message': 'Password changed successfully'})

@auth_bp.route('/update-profile', methods=['POST'])
@login_required
def update_profile():
    try:
        data = request.get_json()
        
        # Track changed fields
        changed_fields = []
        
        # Update user information
        if 'name' in data and data['name'] != current_user.name:
            current_user.name = data['name']
            changed_fields.append('name')
            
        if 'phone' in data and data['phone'] != current_user.phone:
            current_user.phone = data['phone']
            changed_fields.append('phone')
            
        if 'location' in data and data['location'] != current_user.location:
            current_user.location = data['location']
            changed_fields.append('location')
            
        if 'company' in data and data['company'] != current_user.company:
            current_user.company = data['company']
            changed_fields.append('company')
            
        if 'timezone' in data and data['timezone'] != current_user.timezone:
            current_user.timezone = data['timezone']
            changed_fields.append('timezone')
            
        if 'language' in data and data['language'] != current_user.language:
            current_user.language = data['language']
            changed_fields.append('language')
            
        if 'date_format' in data and data['date_format'] != current_user.date_format:
            current_user.date_format = data['date_format']
            changed_fields.append('date_format')
        
        if changed_fields:
            current_user.updated_at = datetime.utcnow()
            
            # Log activity using ActivityLog
            activity = ActivityLog(
                user_id=current_user.id,
                activity_type='profile_update',
                title='Profile Updated',
                description=f'Updated profile fields: {", ".join(changed_fields)}',
                ip_address=request.remote_addr,
                user_agent=request.user_agent.string if request.user_agent else None,
                log_metadata={'action': 'update_profile', 'fields': changed_fields},
                timestamp=datetime.utcnow()
            )
            db.session.add(activity)
            
            db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Profile updated successfully',
            'user': {
                'name': current_user.name,
                'email': current_user.email,
                'phone': current_user.phone,
                'location': current_user.location,
                'company': current_user.company,
                'timezone': current_user.timezone,
                'language': current_user.language,
                'date_format': current_user.date_format
            }
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 400

@auth_bp.route('/update-two-factor', methods=['POST'])
@login_required
def update_two_factor():
    try:
        data = request.get_json()
        enabled = data.get('enabled', False)
        
        current_user.two_factor_enabled = enabled
        current_user.updated_at = datetime.utcnow()
        
        # Log activity using ActivityLog
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='security',
            title='Two-Factor Authentication',
            description=f'Two-factor authentication {"enabled" if enabled else "disabled"}',
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
            log_metadata={'action': 'update_two_factor', 'enabled': enabled},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': f'Two-factor authentication {"enabled" if enabled else "disabled"} successfully'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 400

@auth_bp.route('/update-email-notifications', methods=['POST'])
@login_required
def update_email_notifications():
    try:
        data = request.get_json()
        enabled = data.get('enabled', True)
        
        current_user.email_notifications = enabled
        current_user.updated_at = datetime.utcnow()
        
        # Log activity using ActivityLog
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='settings',
            title='Email Notifications',
            description=f'Email notifications {"enabled" if enabled else "disabled"}',
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
            log_metadata={'action': 'update_email_notifications', 'enabled': enabled},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': f'Email notifications {"enabled" if enabled else "disabled"} successfully'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 400

@auth_bp.route('/export-data')
@login_required
def export_data():
    """Export all user data in JSON format"""
    try:
        # Get user data
        user_data = {
            'profile': {
                'name': current_user.name,
                'email': current_user.email,
                'phone': current_user.phone,
                'location': current_user.location,
                'company': current_user.company,
                'timezone': current_user.timezone,
                'role': current_user.role,
                'provider': current_user.provider,
                'created_at': current_user.created_at.isoformat() if current_user.created_at else None,
                'last_login': current_user.last_login.isoformat() if current_user.last_login else None,
                'email_verified': current_user.email_verified,
                'two_factor_enabled': current_user.two_factor_enabled
            },
            'settings': {
                'email_notifications': current_user.email_notifications,
                'language': current_user.language,
                'date_format': current_user.date_format
            },
            'cloud_configs': {},
            'exported_at': datetime.utcnow().isoformat()
        }
        
        # Get AWS config if exists
        if current_user.aws_config:
            aws_config = current_user.aws_config
            user_data['cloud_configs']['aws'] = {
                'account_name': aws_config.account_name,
                'account_id': aws_config.account_id,
                'default_region': aws_config.default_region,
                'connection_status': aws_config.connection_status,
                'is_configured': aws_config.is_configured,
                'scan_all_regions': aws_config.scan_all_regions,
                'selected_regions': aws_config.selected_regions,
                'created_at': aws_config.created_at.isoformat() if aws_config.created_at else None,
                'last_scan_at': aws_config.last_scan_at.isoformat() if aws_config.last_scan_at else None
            }
        
        # Get Azure config if exists
        if current_user.azure_config:
            azure_config = current_user.azure_config
            user_data['cloud_configs']['azure'] = {
                'account_name': azure_config.account_name,
                'subscription_id': azure_config.subscription_id,
                'connection_status': azure_config.connection_status,
                'is_configured': azure_config.is_configured,
                'scan_all_locations': azure_config.scan_all_locations,
                'selected_locations': azure_config.selected_locations,
                'created_at': azure_config.created_at.isoformat() if azure_config.created_at else None,
                'last_scan_at': azure_config.last_scan_at.isoformat() if azure_config.last_scan_at else None
            }
        
        # Get GCP config if exists
        if current_user.gcp_config:
            gcp_config = current_user.gcp_config
            user_data['cloud_configs']['gcp'] = {
                'account_name': gcp_config.account_name,
                'project_id': gcp_config.project_id,
                'connection_status': gcp_config.connection_status,
                'is_configured': gcp_config.is_configured,
                'scan_all_zones': gcp_config.scan_all_zones,
                'selected_zones': gcp_config.selected_zones,
                'created_at': gcp_config.created_at.isoformat() if gcp_config.created_at else None,
                'last_scan_at': gcp_config.last_scan_at.isoformat() if gcp_config.last_scan_at else None
            }
        
        # Get recent activities (last 100)
        activities = ActivityLog.query.filter_by(user_id=current_user.id)\
            .order_by(ActivityLog.timestamp.desc())\
            .limit(100).all()
        
        user_data['recent_activities'] = []
        for activity in activities:
            user_data['recent_activities'].append({
                'activity_type': activity.activity_type,
                'title': activity.title,
                'description': activity.description,
                'timestamp': activity.timestamp.isoformat() if activity.timestamp else None,
                'ip_address': activity.ip_address,
                'provider': activity.provider
            })
        
        # Create JSON file
        json_data = json.dumps(user_data, indent=2, default=str)
        bytes_io = BytesIO(json_data.encode('utf-8'))
        
        # Log export activity
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='export',
            title='Data Export',
            description='User exported their data',
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
            log_metadata={'action': 'export_data'},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        db.session.commit()
        
        filename = f"autoguardian-data-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.json"
        
        return send_file(
            bytes_io,
            as_attachment=True,
            download_name=filename,
            mimetype='application/json'
        )
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 400

@auth_bp.route('/sessions')
@login_required
def user_sessions():
    """Get user's active sessions"""
    sessions = UserSession.query.filter_by(
        user_id=current_user.id,
        is_active=True
    ).order_by(UserSession.last_activity.desc()).all()
    
    sessions_data = []
    for sess in sessions:
        sessions_data.append({
            'id': sess.id,
            'ip_address': sess.ip_address,
            'user_agent': sess.user_agent,
            'device_type': sess.device_type,
            'location': sess.location,
            'created_at': sess.created_at.isoformat() if sess.created_at else None,
            'last_activity': sess.last_activity.isoformat() if sess.last_activity else None,
            'expires_at': sess.expires_at.isoformat() if sess.expires_at else None,
            'is_current': sess.session_id == session.get('session_id')
        })
    
    return jsonify({'success': True, 'sessions': sessions_data})

@auth_bp.route('/revoke-session/<int:session_id>', methods=['POST'])
@login_required
def revoke_session(session_id):
    """Revoke a specific session"""
    session_record = UserSession.query.filter_by(
        id=session_id,
        user_id=current_user.id
    ).first()
    
    if not session_record:
        return jsonify({'success': False, 'error': 'Session not found'}), 404
    
    session_record.is_active = False
    session_record.last_activity = datetime.utcnow()
    
    # Log activity
    activity = ActivityLog(
        user_id=current_user.id,
        activity_type='security',
        title='Session Revoked',
        description=f'Session revoked from {session_record.ip_address or "unknown"}',
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
        log_metadata={'action': 'revoke_session', 'session_id': session_id},
        timestamp=datetime.utcnow()
    )
    db.session.add(activity)
    
    db.session.commit()
    
    return jsonify({'success': True, 'message': 'Session revoked successfully'})

@auth_bp.route('/login-history')
@login_required
def login_history():
    activities = ActivityLog.query.filter_by(
        user_id=current_user.id,
        activity_type='login'
    ).order_by(ActivityLog.timestamp.desc()).limit(50).all()
    
    # Convert to template-friendly objects
    login_history = []
    for act in activities:
        login_history.append({
            'id': act.id,
            'timestamp': act.timestamp,
            'status': 'SUCCESS' if 'success' in act.description.lower() else 'FAILED',
            'ip_address': act.ip_address or 'Unknown',
            'city': 'Unknown',
            'country': '',
            'isp': 'Unknown ISP',
            'device_type': get_device_type(act.user_agent or ''),
            'browser': extract_browser(act.user_agent or ''),
            'two_factor_used': False,
            'is_current_ip': act.ip_address == request.remote_addr,
            'suspicious': False
        })
    
    # Compute stats
    total_logins = len(login_history)
    successful_logins = sum(1 for l in login_history if l['status'] == 'SUCCESS')
    failed_logins = total_logins - successful_logins
    unique_ips = len(set(l['ip_address'] for l in login_history))

    return render_template(
        'login_history.html',
        login_history=login_history,
        total_logins=total_logins,
        successful_logins=successful_logins,
        failed_logins=failed_logins,
        unique_ips=unique_ips
    )

@auth_bp.route('/verify-email', methods=['POST'])
@login_required
def verify_email():
    """Send email verification"""
    # In a real application, this would send a verification email
    
    current_user.email_verified = True
    current_user.updated_at = datetime.utcnow()
    
    # Log activity
    activity = ActivityLog(
        user_id=current_user.id,
        activity_type='email_verification',
        title='Email Verified',
        description='User email verified',
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
        log_metadata={'action': 'verify_email'},
        timestamp=datetime.utcnow()
    )
    db.session.add(activity)
    
    db.session.commit()
    
    return jsonify({
        'success': True,
        'message': 'Email verified successfully.'
    })

@auth_bp.route('/delete-account', methods=['POST'])
@login_required
def delete_account():
    """Delete user account (soft delete)"""
    try:
        data = request.get_json()
        password = data.get('password')
        
        if not password:
            return jsonify({'success': False, 'error': 'Password is required'}), 400
        
        # Verify password
        if not check_password_hash(current_user.password_hash, password):
            return jsonify({'success': False, 'error': 'Incorrect password'}), 400
        
        # Log deletion activity before deactivating
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='account_deletion',
            title='Account Deleted',
            description='User account marked for deletion',
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
            log_metadata={'action': 'delete_account'},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        
        # Soft delete: mark as inactive
        current_user.is_active = False
        current_user.updated_at = datetime.utcnow()
        
        # Revoke all active sessions
        UserSession.query.filter_by(user_id=current_user.id, is_active=True).update(
            {'is_active': False, 'last_activity': datetime.utcnow()}
        )
        
        db.session.commit()
        
        # Logout user
        logout_user()
        session.clear()
        
        return jsonify({
            'success': True,
            'message': 'Account deleted successfully. You will be logged out.'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 400

# ============ HELPER FUNCTIONS ============

def get_device_type(user_agent):
    """Extract device type from user agent string"""
    if not user_agent:
        return 'desktop'
    
    user_agent_lower = user_agent.lower()
    
    if 'mobile' in user_agent_lower:
        return 'mobile'
    elif 'tablet' in user_agent_lower:
        return 'tablet'
    elif 'windows' in user_agent_lower:
        return 'windows'
    elif 'mac' in user_agent_lower:
        return 'mac'
    elif 'linux' in user_agent_lower:
        return 'linux'
    else:
        return 'desktop'

def extract_browser(user_agent):
    """Extract browser name from user agent"""
    if not user_agent:
        return 'Unknown'
    
    user_agent_lower = user_agent.lower()
    
    if 'chrome' in user_agent_lower and 'edge' not in user_agent_lower:
        return 'Chrome'
    elif 'firefox' in user_agent_lower:
        return 'Firefox'
    elif 'safari' in user_agent_lower and 'chrome' not in user_agent_lower:
        return 'Safari'
    elif 'edge' in user_agent_lower:
        return 'Edge'
    elif 'opera' in user_agent_lower or 'opr' in user_agent_lower:
        return 'Opera'
    else:
        return 'Unknown'

def get_location_from_ip(ip_address):
    """Get location from IP address (simplified version)"""
    # In a real application, you would use a service like ipinfo.io or MaxMind
    # For now, return a placeholder
    if ip_address == '127.0.0.1' or ip_address == '::1' or ip_address == 'localhost':
        return 'Localhost'
    else:
        return 'Unknown'

# ============ ERROR HANDLERS ============

@auth_bp.errorhandler(ValidationError)
def handle_validation_error(e):
    return jsonify({'success': False, 'error': e.messages}), 400

@auth_bp.errorhandler(404)
def not_found_error(e):
    return jsonify({'success': False, 'error': 'Resource not found'}), 404

@auth_bp.errorhandler(500)
def internal_error(e):
    db.session.rollback()
    return jsonify({'success': False, 'error': 'Internal server error'}), 500


@auth_bp.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Forgot password page"""
    if request.method == 'POST':
        email = request.form.get('email')
        user = User.query.filter_by(email=email).first()
        
        if user:
            # In a real app, send reset email here
            flash('Password reset instructions sent to your email', 'info')
        else:
            flash('Email not found', 'danger')
            
        return redirect(url_for('auth.login'))
    
    return render_template('forgot_password.html')

@auth_bp.route('/oauth/<provider>')
def oauth_login(provider):
    """OAuth login (Google/Microsoft)"""
    if provider not in ['google', 'microsoft']:
        return "Provider not supported", 400
    
    # In a real app, redirect to OAuth provider
    flash(f'{provider.capitalize()} login coming soon!', 'info')
    return redirect(url_for('auth.login'))