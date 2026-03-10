# backend/app/routes/home_routes.py
from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for, current_app, send_file
from flask_login import login_required, current_user
from sqlalchemy import func
from werkzeug.utils import secure_filename
from datetime import datetime, timedelta
import os
import json
import uuid
import traceback
from io import StringIO, BytesIO
import csv

from app.forms import APIForm, ChangePasswordForm, ProfileForm, NotificationForm
from app.models import (
    ActivityLog, ComplianceCheck, CostRecord, Resource, 
    ResourceMetric, SecurityScan, Alert, UserSession, UserActivity,
    AWSConfig, AzureConfig, GCPConfig, User, Vulnerability
)
from app.database import db

home_bp = Blueprint('home', __name__)

# =========================
# CONSTANTES
# =========================

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
UPLOAD_FOLDER = 'app/static/uploads/profile_pictures'
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5MB

# =========================
# FONCTIONS HELPER
# =========================

def format_time_ago(dt):
    """Formater une date en 'il y a X temps'"""
    if not dt:
        return 'N/A'
    
    now = datetime.utcnow()
    diff = now - dt
    
    if diff.days > 365:
        years = diff.days // 365
        return f"{years} year{'s' if years > 1 else ''} ago"
    elif diff.days > 30:
        months = diff.days // 30
        return f"{months} month{'s' if months > 1 else ''} ago"
    elif diff.days > 7:
        weeks = diff.days // 7
        return f"{weeks} week{'s' if weeks > 1 else ''} ago"
    elif diff.days > 0:
        return f"{diff.days} day{'s' if diff.days > 1 else ''} ago"
    elif diff.seconds > 3600:
        hours = diff.seconds // 3600
        return f"{hours} hour{'s' if hours > 1 else ''} ago"
    elif diff.seconds > 60:
        minutes = diff.seconds // 60
        return f"{minutes} minute{'s' if minutes > 1 else ''} ago"
    else:
        return "just now"

def get_provider_icon_class(provider):
    """Obtenir la classe d'icône pour un fournisseur cloud"""
    provider = provider.lower() if provider else ''
    if provider == 'aws':
        return 'fab fa-aws'
    elif provider == 'azure':
        return 'fab fa-microsoft'
    elif provider == 'gcp':
        return 'fab fa-google'
    else:
        return 'fas fa-cloud'

def get_client_ip():
    """Obtenir l'adresse IP du client"""
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr or '0.0.0.0'

def calculate_trend_percentage(new_count, old_count):
    """Calculer le pourcentage de tendance"""
    if old_count == 0:
        return 100 if new_count > 0 else 0
    return int(((new_count - old_count) / old_count) * 100)

def calculate_compliance_score(user_id, time_filter=None, end_time=None):
    """Calculer le score de conformité"""
    try:
        query = ComplianceCheck.query.filter_by(user_id=user_id)
        
        if time_filter:
            if end_time:
                query = query.filter(
                    ComplianceCheck.last_check >= time_filter,
                    ComplianceCheck.last_check <= end_time
                )
            else:
                query = query.filter(ComplianceCheck.last_check >= time_filter)
        
        checks = query.all()
        
        if not checks:
            return 95  # Default score when no checks exist
        
        passed = sum(1 for check in checks if check.status == 'passed')
        total = len(checks)
        
        return int((passed / total) * 100) if total > 0 else 100
        
    except Exception as e:
        print(f"Error calculating compliance score: {e}")
        return 85

def get_resource_stats(user_id):
    """Obtenir les statistiques des ressources par type"""
    try:
        results = db.session.query(
            Resource.resource_type,
            func.count(Resource.id)
        ).filter(
            Resource.user_id == user_id
        ).group_by(
            Resource.resource_type
        ).all()
        
        return {r[0]: r[1] for r in results}
    except Exception as e:
        print(f"Error getting resource stats: {e}")
        return {}

def get_alert_stats(user_id):
    """Obtenir les statistiques des alertes par sévérité"""
    stats = {}
    try:
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            stats[severity] = Alert.query.filter_by(
                user_id=user_id, 
                severity=severity, 
                status='new'
            ).count()
    except Exception as e:
        print(f"Error getting alert stats: {e}")
        stats = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    return stats

def get_vulnerabilities_by_severity(user_id):
    """Obtenir les vulnérabilités par sévérité"""
    vulns = {}
    try:
        results = db.session.query(
            Vulnerability.severity,
            func.count(Vulnerability.id)
        ).join(
            Resource
        ).filter(
            Resource.user_id == user_id
        ).group_by(
            Vulnerability.severity
        ).all()
        
        vulns = {r[0]: r[1] for r in results}
    except Exception as e:
        print(f"Error getting vulnerabilities: {e}")
    
    # Ensure all severities exist
    for severity in ['critical', 'high', 'medium', 'low', 'info']:
        if severity not in vulns:
            vulns[severity] = 0
    
    return vulns

def get_regions_stats(user_id):
    """Obtenir les statistiques par région"""
    try:
        results = db.session.query(
            Resource.region,
            func.count(Resource.id)
        ).filter(
            Resource.user_id == user_id,
            Resource.region.isnot(None)
        ).group_by(
            Resource.region
        ).all()
        
        return {r[0]: r[1] for r in results}
    except Exception as e:
        print(f"Error getting region stats: {e}")
        return {}

def get_alerts_timeline_data(user_id, days=7):
    """Obtenir les données de la timeline des alertes"""
    try:
        end_date = datetime.utcnow()
        start_date = end_date - timedelta(days=days)
        
        # Generate all dates in range
        dates = []
        current = start_date
        while current <= end_date:
            dates.append(current.date())
            current += timedelta(days=1)
        
        # Query alerts per day
        results = db.session.query(
            func.date(Alert.created_at),
            func.count(Alert.id)
        ).filter(
            Alert.user_id == user_id,
            Alert.created_at >= start_date
        ).group_by(
            func.date(Alert.created_at)
        ).all()
        
        # Create lookup dictionary
        alerts_by_date = {r[0]: r[1] for r in results}
        
        # Build data arrays
        labels = [d.strftime('%b %d') for d in dates]
        data = [alerts_by_date.get(d, 0) for d in dates]
        
        avg = sum(data) / len(data) if data else 0
        
        return {
            'labels': labels,
            'data': data,
            'avg': round(avg, 1)
        }
    except Exception as e:
        print(f"Error getting alerts timeline: {e}")
        return {
            'labels': [],
            'data': [],
            'avg': 0
        }

def get_compliance_stats(user_id):
    """Obtenir les statistiques de conformité"""
    try:
        passed = ComplianceCheck.query.filter_by(
            user_id=user_id,
            status='passed'
        ).count()
        
        failed = ComplianceCheck.query.filter_by(
            user_id=user_id,
            status='failed'
        ).count()
        
        return {
            'passed': passed,
            'failed': failed
        }
    except Exception as e:
        print(f"Error getting compliance stats: {e}")
        return {'passed': 0, 'failed': 0}

def get_provider_config_status(user_id):
    """Obtenir le statut de configuration des providers"""
    user = User.query.get(user_id)
    status = {
        'aws': {
            'configured': False,
            'connection_status': 'disconnected',
            'last_scan': None,
            'account_name': 'AWS'
        },
        'azure': {
            'configured': False,
            'connection_status': 'disconnected',
            'last_scan': None,
            'account_name': 'Azure'
        },
        'gcp': {
            'configured': False,
            'connection_status': 'disconnected',
            'last_scan': None,
            'account_name': 'GCP'
        }
    }
    
    try:
        if user:
            if user.aws_config:
                status['aws'] = {
                    'configured': user.aws_config.is_configured,
                    'connection_status': user.aws_config.connection_status,
                    'last_scan': user.aws_config.last_scan_at,
                    'account_name': user.aws_config.account_name
                }
            if user.azure_config:
                status['azure'] = {
                    'configured': user.azure_config.is_configured,
                    'connection_status': user.azure_config.connection_status,
                    'last_scan': user.azure_config.last_scan_at,
                    'account_name': user.azure_config.account_name
                }
            if user.gcp_config:
                status['gcp'] = {
                    'configured': user.gcp_config.is_configured,
                    'connection_status': user.gcp_config.connection_status,
                    'last_scan': user.gcp_config.last_scan_at,
                    'account_name': user.gcp_config.account_name
                }
    except Exception as e:
        print(f"Error getting provider config status: {e}")
    
    return status

# =========================
# BASIC PAGES
# =========================

@home_bp.route('/')
@home_bp.route('/home')
def index():
    return render_template('index.html')

@home_bp.route('/system-health')
@login_required
def system_health():
    return render_template('system_health.html')

@home_bp.route('/about')
def about():
    return render_template('about.html')

@home_bp.route('/settings')
@login_required
def settings():
    return render_template('settings.html')

@home_bp.route('/settings/full')
@login_required
def settings_full():
    profile_form = ProfileForm(obj=current_user)
    password_form = ChangePasswordForm()
    notification_form = NotificationForm()
    api_form = APIForm()
    return render_template('settings.html',
                           profile_form=profile_form,
                           password_form=password_form,
                           notification_form=notification_form,
                           api_form=api_form,
                           now=datetime.utcnow())

# =========================
# UPLOAD PROFILE PICTURE
# =========================

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@home_bp.route('/upload-profile-picture', methods=['POST'])
@login_required
def upload_profile_picture():
    """Upload une nouvelle photo de profil"""
    try:
        if 'profile_picture' not in request.files:
            return jsonify({'success': False, 'error': 'No file provided'}), 400
        
        file = request.files['profile_picture']
        
        if file.filename == '':
            return jsonify({'success': False, 'error': 'No file selected'}), 400
        
        if not allowed_file(file.filename):
            return jsonify({'success': False, 'error': 'File type not allowed. Use PNG, JPG, or GIF'}), 400
        
        # Check file size
        file.seek(0, os.SEEK_END)
        file_length = file.tell()
        file.seek(0)
        
        if file_length > MAX_FILE_SIZE:
            return jsonify({'success': False, 'error': 'File too large (max 5MB)'}), 400
        
        # Delete old picture if exists
        if current_user.profile_picture:
            old_file_path = os.path.join(current_app.root_path, 'static', 'uploads', 'profile_pictures', current_user.profile_picture)
            if os.path.exists(old_file_path):
                try:
                    os.remove(old_file_path)
                except:
                    pass
        
        # Save new picture
        original_filename = secure_filename(file.filename)
        file_extension = original_filename.rsplit('.', 1)[1].lower() if '.' in original_filename else 'jpg'
        unique_filename = f"{uuid.uuid4().hex}.{file_extension}"
        
        upload_path = os.path.join(current_app.root_path, 'static', 'uploads', 'profile_pictures')
        os.makedirs(upload_path, exist_ok=True)
        
        file_path = os.path.join(upload_path, unique_filename)
        file.save(file_path)
        
        current_user.profile_picture = unique_filename
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Profile picture updated successfully',
            'filename': unique_filename,
            'url': url_for('static', filename=f'uploads/profile_pictures/{unique_filename}')
        })
        
    except Exception as e:
        print(f"Error uploading profile picture: {str(e)}")
        return jsonify({'success': False, 'error': 'Server error while uploading file'}), 500

@home_bp.route('/remove-profile-picture', methods=['POST'])
@login_required
def remove_profile_picture():
    """Supprime la photo de profil"""
    try:
        if current_user.profile_picture:
            file_path = os.path.join(current_app.root_path, 'static', 'uploads', 'profile_pictures', current_user.profile_picture)
            if os.path.exists(file_path):
                os.remove(file_path)
            
            current_user.profile_picture = None
            db.session.commit()
            
            return jsonify({
                'success': True,
                'message': 'Profile picture removed successfully'
            })
        
        return jsonify({'success': False, 'error': 'No profile picture to remove'}), 400
        
    except Exception as e:
        print(f"Error removing profile picture: {str(e)}")
        return jsonify({'success': False, 'error': 'Server error while removing file'}), 500

@home_bp.route('/update-profile', methods=['POST'])
@login_required
def update_profile():
    """Met à jour les informations du profil"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'success': False, 'error': 'No data provided'}), 400
        
        if not data.get('name'):
            return jsonify({'success': False, 'error': 'Name is required'}), 400
        
        current_user.name = data.get('name', current_user.name)
        current_user.phone = data.get('phone', current_user.phone)
        current_user.location = data.get('location', current_user.location)
        current_user.company = data.get('company', current_user.company)
        current_user.timezone = data.get('timezone', current_user.timezone)
        current_user.updated_at = datetime.utcnow()
        
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Profile updated successfully'
        })
        
    except Exception as e:
        print(f"Error updating profile: {str(e)}")
        return jsonify({'success': False, 'error': 'Server error while updating profile'}), 500

# =========================
# SESSIONS MANAGEMENT
# =========================

@home_bp.route('/sessions')
@login_required
def sessions():
    """Page de gestion des sessions"""
    try:
        current_session = UserSession.query.filter_by(
            user_id=current_user.id,
            is_active=True
        ).order_by(UserSession.last_activity.desc()).first()
        
        active_sessions = UserSession.query.filter_by(
            user_id=current_user.id,
            is_active=True
        ).order_by(UserSession.last_activity.desc()).all()
        
        recent_sessions = UserSession.query.filter_by(
            user_id=current_user.id
        ).order_by(UserSession.created_at.desc()).limit(100).all()
        
        statistics = calculate_session_statistics(current_user.id)
        
        # Format sessions for template
        formatted_current_session = current_session.to_template_dict() if current_session and hasattr(current_session, 'to_template_dict') else {
            'device_info': {'browser': 'Unknown', 'os': 'Unknown'},
            'ip_address': 'Unknown',
            'location': 'Unknown',
            'login_time': datetime.utcnow(),
            'last_activity': datetime.utcnow(),
            'session_id': 'N/A',
        }
        
        formatted_active_sessions = []
        for session in active_sessions:
            if hasattr(session, 'to_template_dict'):
                formatted_active_sessions.append(session.to_template_dict())
            else:
                formatted_active_sessions.append({
                    'device_info': {'browser': 'Unknown', 'os': 'Unknown'},
                    'ip_address': session.ip_address or 'Unknown',
                    'location': 'Unknown',
                    'login_time': session.created_at,
                    'last_activity': session.last_activity,
                    'session_id': session.session_id,
                    'is_current': session.session_id == (current_session.session_id if current_session else None)
                })
        
        formatted_recent_sessions = []
        for session in recent_sessions:
            if hasattr(session, 'to_template_dict'):
                formatted_recent_sessions.append(session.to_template_dict())
            else:
                formatted_recent_sessions.append({
                    'device_info': {'browser': 'Unknown', 'os': 'Unknown'},
                    'ip_address': session.ip_address or 'Unknown',
                    'location': 'Unknown',
                    'login_time': session.created_at,
                    'last_activity': session.last_activity,
                    'session_id': session.session_id,
                    'is_active': session.is_active
                })
        
        return render_template('sessions.html',
                             current_session=formatted_current_session,
                             active_sessions=formatted_active_sessions,
                             recent_sessions=formatted_recent_sessions,
                             statistics=statistics)
    except Exception as e:
        print(f"Error in sessions page: {e}")
        traceback.print_exc()
        return render_template('sessions.html',
                             current_session={},
                             active_sessions=[],
                             recent_sessions=[],
                             statistics={'total_sessions': 0, 'active_sessions': 0})

@home_bp.route('/api/sessions/refresh', methods=['POST'])
@login_required
def refresh_sessions_api():
    """API pour rafraîchir les sessions"""
    try:
        expired_sessions = UserSession.query.filter_by(
            user_id=current_user.id,
            is_active=True
        ).all()
        
        for session in expired_sessions:
            if session.is_expired():
                session.is_active = False
                session.last_activity = datetime.utcnow()
        
        db.session.commit()
        
        return jsonify({'success': True, 'message': 'Sessions refreshed'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@home_bp.route('/api/session/details', methods=['GET'])
@login_required
def get_session_details_api():
    """API pour obtenir les détails d'une session"""
    session_id = request.args.get('session_id')
    if not session_id:
        return jsonify({'success': False, 'error': 'Session ID required'}), 400
    
    session = UserSession.query.filter_by(
        session_id=session_id,
        user_id=current_user.id
    ).first()
    
    if not session:
        return jsonify({'success': False, 'error': 'Session not found'}), 404
    
    session_details = {
        'session_id': session.session_id,
        'ip_address': session.ip_address,
        'user_agent': session.user_agent,
        'device_type': session.device_type,
        'location': session.location,
        'is_active': session.is_active,
        'created_at': session.created_at.isoformat() if session.created_at else None,
        'last_activity': session.last_activity.isoformat() if session.last_activity else None,
        'expires_at': session.expires_at.isoformat() if session.expires_at else None
    }
    
    return jsonify({'success': True, 'session': session_details})

@home_bp.route('/api/session/terminate', methods=['POST'])
@login_required
def terminate_session_api():
    """API pour terminer une session"""
    data = request.get_json()
    session_id = data.get('session_id') if data else None
    
    if not session_id:
        return jsonify({'success': False, 'error': 'Session ID required'}), 400
    
    session = UserSession.query.filter_by(
        session_id=session_id,
        user_id=current_user.id
    ).first()
    
    if not session:
        return jsonify({'success': False, 'error': 'Session not found'}), 404
    
    try:
        if session.is_active:
            session.is_active = False
            session.last_activity = datetime.utcnow()
            
            activity = UserActivity(
                user_id=current_user.id,
                activity_type='session_terminated',
                description=f'Terminated session from {session.ip_address}',
                ip_address=get_client_ip(),
                user_agent=request.user_agent.string if request.user_agent else None,
                activity_metadata=json.dumps({'session_id': session_id})
            )
            db.session.add(activity)
            
            db.session.commit()
        
        return jsonify({'success': True, 'message': 'Session terminated'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@home_bp.route('/api/sessions/terminate-all', methods=['POST'])
@login_required
def terminate_all_sessions_api():
    """API pour terminer toutes les sessions sauf la courante"""
    current_session_id = request.cookies.get('session')
    
    try:
        active_sessions = UserSession.query.filter_by(
            user_id=current_user.id,
            is_active=True
        ).all()
        
        terminated_count = 0
        for session in active_sessions:
            if session.session_id != current_session_id:
                session.is_active = False
                session.last_activity = datetime.utcnow()
                terminated_count += 1
        
        if terminated_count > 0:
            activity = UserActivity(
                user_id=current_user.id,
                activity_type='all_sessions_terminated',
                description=f'Terminated all {terminated_count} other sessions',
                ip_address=get_client_ip(),
                user_agent=request.user_agent.string if request.user_agent else None,
                activity_metadata=json.dumps({'count': terminated_count})
            )
            db.session.add(activity)
            
            db.session.commit()
        
        return jsonify({
            'success': True, 
            'message': f'Terminated {terminated_count} sessions',
            'count': terminated_count
        })
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@home_bp.route('/api/session/delete-history', methods=['POST'])
@login_required
def delete_session_history_api():
    """API pour supprimer l'historique des sessions"""
    data = request.get_json()
    session_ids = data.get('session_ids', []) if data else []
    
    if not session_ids:
        return jsonify({'success': False, 'error': 'No sessions specified'}), 400
    
    try:
        sessions_to_delete = UserSession.query.filter(
            UserSession.session_id.in_(session_ids),
            UserSession.user_id == current_user.id
        ).all()
        
        deleted_count = 0
        for session in sessions_to_delete:
            if not session.is_active:
                db.session.delete(session)
                deleted_count += 1
        
        if deleted_count > 0:
            activity = UserActivity(
                user_id=current_user.id,
                activity_type='session_history_cleared',
                description=f'Deleted {deleted_count} sessions from history',
                ip_address=get_client_ip(),
                user_agent=request.user_agent.string if request.user_agent else None,
                activity_metadata=json.dumps({'count': deleted_count})
            )
            db.session.add(activity)
            
            db.session.commit()
        
        return jsonify({
            'success': True,
            'message': f'Deleted {deleted_count} sessions from history',
            'count': deleted_count
        })
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@home_bp.route('/api/session/clear-all-history', methods=['POST'])
@login_required
def clear_all_history_api():
    """API pour supprimer tout l'historique des sessions"""
    try:
        sessions_to_delete = UserSession.query.filter_by(
            user_id=current_user.id,
            is_active=False
        ).all()
        
        deleted_count = len(sessions_to_delete)
        for session in sessions_to_delete:
            db.session.delete(session)
        
        if deleted_count > 0:
            activity = UserActivity(
                user_id=current_user.id,
                activity_type='all_session_history_cleared',
                description=f'Cleared all session history ({deleted_count} sessions)',
                ip_address=get_client_ip(),
                user_agent=request.user_agent.string if request.user_agent else None,
                activity_metadata=json.dumps({'count': deleted_count})
            )
            db.session.add(activity)
            
            db.session.commit()
        
        return jsonify({
            'success': True,
            'message': f'Deleted {deleted_count} sessions from history',
            'count': deleted_count
        })
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

def calculate_session_statistics(user_id):
    """Calculer les statistiques des sessions"""
    try:
        total_sessions = UserSession.query.filter_by(user_id=user_id).count()
        
        active_sessions = UserSession.query.filter_by(
            user_id=user_id, 
            is_active=True
        ).count()
        
        sessions = UserSession.query.filter_by(user_id=user_id).all()
        total_duration = timedelta()
        valid_sessions = 0
        
        for session in sessions:
            if not session.is_active and session.last_activity and session.created_at:
                duration = session.last_activity - session.created_at
                total_duration += duration
                valid_sessions += 1
        
        avg_duration_seconds = total_duration.total_seconds() / valid_sessions if valid_sessions > 0 else 0
        avg_duration_str = format_duration(avg_duration_seconds)
        
        locations = set()
        for session in sessions:
            if session.location:
                try:
                    if hasattr(session, 'get_location_info'):
                        loc_info = session.get_location_info()
                        if loc_info.get('country') and loc_info['country'] != 'Unknown':
                            city = loc_info.get('city', '')
                            country = loc_info.get('country', '')
                            if city and country:
                                locations.add(f"{city}, {country}")
                except:
                    pass
        
        return {
            'total_sessions': total_sessions,
            'active_sessions': active_sessions,
            'avg_session_duration': avg_duration_str,
            'unique_locations': len(locations),
            'suspicious_sessions': 0
        }
    except Exception as e:
        print(f"Error calculating session statistics: {e}")
        return {
            'total_sessions': 0,
            'active_sessions': 0,
            'avg_session_duration': '0s',
            'unique_locations': 0,
            'suspicious_sessions': 0
        }

def format_duration(seconds):
    """Formater une durée en secondes vers un format lisible"""
    if seconds < 60:
        return f"{int(seconds)}s"
    elif seconds < 3600:
        minutes = int(seconds // 60)
        secs = int(seconds % 60)
        return f"{minutes}m {secs}s"
    else:
        hours = int(seconds // 3600)
        minutes = int((seconds % 3600) // 60)
        return f"{hours}h {minutes}m"

# =========================
# RESOURCES PAGES
# =========================

@home_bp.route('/resources')
@login_required
def resources():
    """List all resources"""
    resources_list = Resource.query.filter_by(user_id=current_user.id).all()
    return render_template('resources.html', resources=resources_list)

@home_bp.route('/resource/<int:resource_id>')
@login_required
def resource_detail(resource_id):
    """View resource details"""
    resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first_or_404()
    return render_template('resource_detail.html', resource=resource)

@home_bp.route('/resource/<int:resource_id>/vulnerabilities')
@login_required
def resource_vulnerabilities(resource_id):
    """View vulnerabilities for a resource"""
    resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first_or_404()
    vulnerabilities = Vulnerability.query.filter_by(resource_id=resource_id).all()
    return render_template('resource_vulnerabilities.html', resource=resource, vulnerabilities=vulnerabilities)

@home_bp.route('/resource/<int:resource_id>/history')
@login_required
def resource_history(resource_id):
    """View resource history"""
    resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first_or_404()
    return render_template('resource_history.html', resource=resource)

# =========================
# SCAN RESOURCE
# =========================

@home_bp.route('/resource/<int:resource_id>/scan', methods=['POST'])
@login_required
def scan_resource(resource_id):
    """Scan a specific resource"""
    try:
        resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first_or_404()
        
        # Create scan record
        scan = SecurityScan(
            user_id=current_user.id,
            provider=resource.provider,
            scan_type='vulnerability',
            status='pending',
            started_at=datetime.utcnow(),
            scan_metadata={'resource_id': resource_id, 'resource_name': resource.name}
        )
        db.session.add(scan)
        db.session.commit()
        
        # Log activity
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='scan',
            title='Resource Scan Initiated',
            description=f'Security scan started for resource: {resource.name}',
            log_metadata={'resource_id': resource_id, 'scan_id': scan.id},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        db.session.commit()
        
        return jsonify({
            'success': True,
            'scan_id': scan.id,
            'message': 'Scan initiated successfully'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

# =========================
# EXPORT DATA
# =========================

@home_bp.route('/export-data')
@login_required
def export_data():
    """Export user data"""
    try:
        export_type = request.args.get('type', 'full')
        
        if export_type == 'resources':
            data = export_resources(current_user.id)
        elif export_type == 'vulnerabilities':
            data = export_vulnerabilities(current_user.id)
        elif export_type == 'alerts':
            data = export_alerts(current_user.id)
        elif export_type == 'compliance':
            data = export_compliance(current_user.id)
        else:  # full export
            data = export_full(current_user.id)
        
        # Create JSON file
        filename = f"autoguardian-export-{export_type}-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.json"
        
        # Log activity
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='export',
            title='Data Export',
            description=f'Exported {export_type} data',
            log_metadata={'export_type': export_type},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        db.session.commit()
        
        return jsonify(data)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def export_resources(user_id):
    """Export resources data"""
    resources = Resource.query.filter_by(user_id=user_id).all()
    return [{
        'id': r.id,
        'provider': r.provider,
        'resource_id': r.resource_id,
        'resource_type': r.resource_type,
        'name': r.name,
        'region': r.region,
        'zone': r.zone,
        'status': r.status,
        'tags': r.tags,
        'metadata': r.resource_metadata,
        'last_discovered': r.last_discovered.isoformat() if r.last_discovered else None,
        'created_at': r.created_at.isoformat() if r.created_at else None
    } for r in resources]

def export_vulnerabilities(user_id):
    """Export vulnerabilities data"""
    vulns = db.session.query(Vulnerability).join(Resource).filter(
        Resource.user_id == user_id
    ).all()
    
    return [{
        'id': v.id,
        'resource_id': v.resource_id,
        'title': v.title,
        'severity': v.severity,
        'description': v.description,
        'status': v.status,
        'cve_id': v.cve_id,
        'cvss_score': v.cvss_score,
        'detected_at': v.detected_at.isoformat() if v.detected_at else None,
        'resolved_at': v.resolved_at.isoformat() if v.resolved_at else None
    } for v in vulns]

def export_alerts(user_id):
    """Export alerts data"""
    alerts = Alert.query.filter_by(user_id=user_id).all()
    return [{
        'id': a.id,
        'title': a.title,
        'description': a.description,
        'severity': a.severity,
        'status': a.status,
        'provider': a.provider,
        'resource_name': a.resource_name,
        'resource_type': a.resource_type,
        'resource_id': a.resource_id,
        'created_at': a.created_at.isoformat() if a.created_at else None,
        'resolved_at': a.resolved_at.isoformat() if a.resolved_at else None
    } for a in alerts]

def export_compliance(user_id):
    """Export compliance data"""
    checks = ComplianceCheck.query.filter_by(user_id=user_id).all()
    return [{
        'id': c.id,
        'provider': c.provider,
        'standard': c.standard,
        'framework': c.framework,
        'check_id': c.check_id,
        'check_name': c.check_name,
        'status': c.status,
        'severity': c.severity,
        'details': c.details,
        'last_check': c.last_check.isoformat() if c.last_check else None
    } for c in checks]

def export_full(user_id):
    """Full export of all user data"""
    return {
        'user': {
            'id': current_user.id,
            'name': current_user.name,
            'email': current_user.email,
            'company': current_user.company,
            'provider': current_user.provider,
            'created_at': current_user.created_at.isoformat() if current_user.created_at else None
        },
        'resources': export_resources(user_id),
        'vulnerabilities': export_vulnerabilities(user_id),
        'alerts': export_alerts(user_id),
        'compliance': export_compliance(user_id),
        'exported_at': datetime.utcnow().isoformat()
    }

# =========================
# SUPPORT PAGES
# =========================

@home_bp.route('/support')
@login_required
def support():
    # Stats simulées pour la page support
    support_stats = {
        'open_tickets': 0,
        'avg_response_time': '< 1 hour',
        'satisfaction_rate': '98%',
        'active_users': 1
    }
    
    docs = [
        {'title': 'Getting Started', 'url': '#', 'category': 'guide'},
        {'title': 'AWS Configuration', 'url': '#', 'category': 'cloud'},
        {'title': 'Azure Configuration', 'url': '#', 'category': 'cloud'},
        {'title': 'GCP Configuration', 'url': '#', 'category': 'cloud'},
        {'title': 'Security Best Practices', 'url': '#', 'category': 'security'},
        {'title': 'API Reference', 'url': '#', 'category': 'api'}
    ]
    
    system_status = {
        'api': 'operational',
        'database': 'operational',
        'scanner': 'operational',
        'last_incident': None
    }
    
    recent_tickets = []
    
    return render_template('support.html',
                         support_stats=support_stats,
                         docs=docs,
                         system_status=system_status,
                         recent_tickets=recent_tickets,
                         current_time=datetime.now())

@home_bp.route('/tickets')
@login_required
def tickets():
    return render_template('tickets.html')

@home_bp.route('/documentation')
def documentation():
    return render_template('documentation.html')

# =========================
# API DASHBOARD STATS (pour l'auto-refresh)
# =========================

@home_bp.route('/api/dashboard-stats')
@login_required
def api_dashboard_stats():
    """API endpoint for dashboard auto-refresh"""
    try:
        vulns_by_severity = get_vulnerabilities_by_severity(current_user.id)
        alerts_timeline = get_alerts_timeline_data(current_user.id)
        
        stats = {
            'total_resources': Resource.query.filter_by(user_id=current_user.id).count(),
            'total_vulnerabilities': sum(vulns_by_severity.values()),
            'open_alerts': Alert.query.filter_by(user_id=current_user.id, status='new').count(),
            'compliance_score': calculate_compliance_score(current_user.id),
            'vulns_by_severity': vulns_by_severity,
            'alerts_timeline': alerts_timeline
        }
        
        return jsonify(stats)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# =========================
# REGISTER BLUEPRINT
# =========================

def init_app(app):
    """Initialize home blueprint with app"""
    app.register_blueprint(home_bp, url_prefix='/')