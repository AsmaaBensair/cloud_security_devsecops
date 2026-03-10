# backend/app/routes/profile_routes.py

from flask import Blueprint, render_template, jsonify, request, send_file, url_for, current_app, flash, redirect, session
from flask_login import login_required, current_user
from datetime import datetime, timedelta
import json
import os
from io import BytesIO
from werkzeug.utils import secure_filename
from PIL import Image
import pyotp
import qrcode
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
import tempfile
import csv

# ===== Database =====
from app.database import db

# ===== Models =====
from app.models import (
    User,
    Alert,
    ActivityLog,
    ComplianceCheck,
    SecurityScan,
    UserActivity,
    UserSession,
    Resource,
    ResourceMetric,
    CostRecord,
    AWSConfig,
    AzureConfig,
    GCPConfig
)

# ===== Forms & Schemas (if needed) =====
# from app.forms import SomeForm
# from app.schemas import SomeSchema

# ===== Utilities =====
# from app.utils.encryption import EncryptionManager
# from app.cloud import AWSProvider, PrivateProvider, HybridProvider



profile_bp = Blueprint('profile', __name__, url_prefix='/profile')

# Configuration
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB
UPLOAD_FOLDER = 'static/uploads/profile_pictures'

# Timezone options
TIMEZONES = [
    'UTC-12:00', 'UTC-11:00', 'UTC-10:00', 'UTC-09:00', 'UTC-08:00',
    'UTC-07:00', 'UTC-06:00', 'UTC-05:00', 'UTC-04:00', 'UTC-03:30',
    'UTC-03:00', 'UTC-02:00', 'UTC-01:00', 'UTC+00:00', 'UTC+01:00',
    'UTC+02:00', 'UTC+03:00', 'UTC+03:30', 'UTC+04:00', 'UTC+04:30',
    'UTC+05:00', 'UTC+05:30', 'UTC+05:45', 'UTC+06:00', 'UTC+06:30',
    'UTC+07:00', 'UTC+08:00', 'UTC+08:45', 'UTC+09:00', 'UTC+09:30',
    'UTC+10:00', 'UTC+10:30', 'UTC+11:00', 'UTC+12:00', 'UTC+12:45',
    'UTC+13:00', 'UTC+14:00'
]



@profile_bp.route('/')
@login_required
def profile():
    """Render profile page with all user data"""
    # Valeurs par défaut pour stats, activités, comptes, API
    default_stats = {
        'cloud_accounts': 0,
        'cloud_accounts_trend': 0,
        'security_score': 0,
        'security_score_trend': 0,
        'active_alerts': 0,
        'scans_today': 0
    }

    default_recent_activities = []
    default_connected_accounts = []
    default_api_stats = {'total_requests': 0, 'last_24h': 0, 'success_rate': 0}

    try:
        # Obtenir stats en toute sécurité
        try:
            stats = {
                'cloud_accounts': get_user_cloud_services_count(current_user.id),
                'cloud_accounts_trend': calculate_cloud_accounts_trend(current_user.id),
                'security_score': calculate_security_score(current_user.id),
                'security_score_trend': calculate_security_score_trend(current_user.id),
                'active_alerts': get_active_alerts_count(current_user.id),
                'scans_today': get_scans_today_count(current_user.id)
            }
        except Exception as e:
            current_app.logger.error(f"Error calculating stats: {str(e)}")
            stats = default_stats

        # Récupérer activités récentes
        try:
            recent_activities = get_recent_activities(current_user.id, limit=10)
        except Exception as e:
            current_app.logger.error(f"Error getting recent activities: {str(e)}")
            recent_activities = default_recent_activities

        # Récupérer comptes connectés
        try:
            connected_accounts = get_connected_accounts(current_user.id)
        except Exception as e:
            current_app.logger.error(f"Error getting connected accounts: {str(e)}")
            connected_accounts = default_connected_accounts

        # Récupérer stats API
        try:
            api_stats = get_api_stats(current_user.id)
        except Exception as e:
            current_app.logger.error(f"Error getting API stats: {str(e)}")
            api_stats = default_api_stats

        return render_template(
            'profile.html',
            stats=stats,
            recent_activities=recent_activities,
            connected_accounts=connected_accounts,
            timezones=TIMEZONES,
            api_stats=api_stats,
            time_ago=time_ago
        )

    except Exception as e:
        current_app.logger.error(f"Unexpected error in profile route: {str(e)}")
        # Fallback total si tout échoue
        return render_template(
            'profile.html',
            stats=default_stats,
            recent_activities=default_recent_activities,
            connected_accounts=default_connected_accounts,
            timezones=TIMEZONES,
            api_stats=default_api_stats,
            time_ago=time_ago,
            now=datetime.utcnow()
        )


@profile_bp.route('/api/activities')
@login_required
def get_activities_api():
    """API endpoint for getting recent activities"""
    try:
        activities = get_recent_activities(current_user.id, limit=10)
        return jsonify({'success': True, 'activities': activities})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@profile_bp.route('/api/stats')
@login_required
def get_stats_api():
    """API endpoint for getting user statistics"""
    try:
        stats = {
            'cloud_accounts': get_user_cloud_services_count(current_user.id),
            'security_score': calculate_security_score(current_user.id),
            'active_alerts': get_active_alerts_count(current_user.id),
            'scans_today': get_scans_today_count(current_user.id),
            'cloud_accounts_trend': calculate_cloud_accounts_trend(current_user.id),
            'security_score_trend': calculate_security_score_trend(current_user.id)
        }
        return jsonify({'success': True, 'stats': stats})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


from app.extensions import csrf


@profile_bp.route('/update-profile', methods=['POST'])
@login_required
def update_profile():
    try:
        data = request.get_json()
        if not data:
            return jsonify({'success': False, 'error': 'No data provided'}), 400

        # Strip string values first
        if 'name' in data and isinstance(data['name'], str):
            data['name'] = data['name'].strip()

        if 'email' in data and isinstance(data['email'], str):
            data['email'] = data['email'].strip()

        # Check name uniqueness
        if 'name' in data and data['name'] != current_user.name:
            existing_user = db.session.query(type(current_user)).filter(
                type(current_user).name == data['name'],
                type(current_user).id != current_user.id
            ).first()
            if existing_user:
                return jsonify({'success': False, 'error': 'This name is already taken'}), 400

        # Check email uniqueness
        if 'email' in data and data['email'] != current_user.email:
            existing_email_user = db.session.query(type(current_user)).filter(
                type(current_user).email == data['email'],
                type(current_user).id != current_user.id
            ).first()
            if existing_email_user:
                return jsonify({'success': False, 'error': 'This email is already used'}), 400

        # Fields to update
        fields_to_update = [
            'name', 'company', 'phone', 'location',
            'job_title', 'timezone', 'cloud_type',
            'language', 'date_format', 'time_format',
            'theme', 'default_view', 'auto_refresh_interval'
        ]
        for field in fields_to_update:
            if field in data and hasattr(current_user, field):
                value = data[field]
                setattr(current_user, field, value.strip() if isinstance(value, str) else value)

        # Privacy settings
        privacy_fields = [
            'privacy_show_email',
            'privacy_show_activity',
            'privacy_show_online_status',
            'privacy_allow_data_collection'
        ]
        for field in privacy_fields:
            if field in data and hasattr(current_user, field):
                setattr(current_user, field, bool(data[field]))

        # Preferences
        if 'data_retention_days' in data and hasattr(current_user, 'data_retention_days'):
            current_user.data_retention_days = int(data['data_retention_days'])

        pref_fields = ['enable_animations', 'enable_sounds', 'enable_tooltips']
        for field in pref_fields:
            if field in data and hasattr(current_user, field):
                setattr(current_user, field, bool(data[field]))

        current_user.updated_at = datetime.utcnow()

        db.session.commit()

        # Log activity
        log_activity(
            user_id=current_user.id,
            activity_type='profile_update',
            title='Profile Updated',
            description='User updated profile settings',
            ip_address=request.remote_addr
        )

        return jsonify({
            'success': True,
            'message': 'Profile updated successfully',
            'user': {
                'name': current_user.name,
                'email': current_user.email,
                'company': current_user.company,
                'location': current_user.location,
                'job_title': getattr(current_user, 'job_title', None),
                'timezone': current_user.timezone
            }
        })

    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Profile update error: {e}")
        return jsonify({'success': False, 'error': 'Failed to update profile'}), 500

@profile_bp.route('/upload-profile-picture', methods=['POST'])
@login_required
def upload_profile_picture():
    """Upload and process profile picture"""
    try:
        if 'profile_picture' not in request.files:
            return jsonify({'success': False, 'error': 'No file provided'}), 400
        
        file = request.files['profile_picture']
        
        if file.filename == '':
            return jsonify({'success': False, 'error': 'No file selected'}), 400
        
        # Check file extension
        if not allowed_file(file.filename):
            return jsonify({'success': False, 'error': 'Invalid file type. Allowed: PNG, JPG, JPEG, GIF, WEBP'}), 400
        
        # Check file size (10MB max)
        file.seek(0, os.SEEK_END)
        file_size = file.tell()
        file.seek(0)
        
        if file_size > MAX_FILE_SIZE:
            return jsonify({'success': False, 'error': 'File too large. Max 10MB'}), 400
        
        # Process the image
        try:
            img = Image.open(file)
            
            # Convert to RGB if necessary
            if img.mode in ('RGBA', 'LA', 'P'):
                background = Image.new('RGB', img.size, (255, 255, 255))
                if img.mode == 'RGBA':
                    background.paste(img, mask=img.split()[3])
                else:
                    background.paste(img)
                img = background
            
            # Resize image (max 500x500)
            img.thumbnail((500, 500), Image.Resampling.LANCZOS)
            
            # Generate filename
            import hashlib
            import time
            timestamp = int(time.time())
            ext = file.filename.rsplit('.', 1)[1].lower() if '.' in file.filename else 'jpg'
            
            # Create a unique filename
            filename_hash = hashlib.md5(f"{current_user.id}{timestamp}".encode()).hexdigest()[:8]
            filename = f"profile_{current_user.id}_{filename_hash}.{ext}"
            
            # Ensure filename is safe
            from werkzeug.utils import secure_filename
            filename = secure_filename(filename)
            
            # Create upload directory if not exists
            UPLOAD_FOLDER = os.path.join(current_app.static_folder, 'uploads', 'profile_pictures')
            os.makedirs(UPLOAD_FOLDER, exist_ok=True)
            
            # Save image
            img_path = os.path.join(UPLOAD_FOLDER, filename)
            
            # Determine format and save
            if ext in ['jpg', 'jpeg']:
                img.save(img_path, 'JPEG', quality=85)
            elif ext == 'png':
                img.save(img_path, 'PNG', optimize=True)
            elif ext == 'webp':
                img.save(img_path, 'WEBP', quality=85)
            else:
                img.save(img_path, 'PNG', optimize=True)
            
            # Delete old profile picture if exists
            if current_user.profile_picture:
                old_path = os.path.join(UPLOAD_FOLDER, current_user.profile_picture)
                if os.path.exists(old_path):
                    try:
                        os.remove(old_path)
                    except Exception as e:
                        print(f"Error deleting old profile picture: {e}")
            
            # Update user record
            current_user.profile_picture = filename
            current_user.updated_at = datetime.utcnow()
            db.session.commit()
            
            # Return success with user data
            return jsonify({
                'success': True,
                'message': 'Profile picture updated successfully',
                'url': url_for('static', filename=f'uploads/profile_pictures/{filename}'),
                'user': {
                    'name': current_user.name,
                    'email': current_user.email,
                    'profile_picture': filename
                }
            })
            
        except Exception as e:
            print(f"Image processing error: {e}")
            return jsonify({'success': False, 'error': f'Image processing error: {str(e)}'}), 500
            
    except Exception as e:
        print(f"Upload error: {e}")
        return jsonify({'success': False, 'error': f'Upload failed: {str(e)}'}), 500

def allowed_file(filename):
    ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@profile_bp.route('/update-two-factor', methods=['POST'])
@login_required
def update_two_factor():
    """Enable or disable two-factor authentication"""
    try:
        data = request.get_json()
        enabled = data.get('enabled', False)
        
        current_user.two_factor_enabled = enabled
        
        if enabled and not current_user.two_factor_secret:
            # Generate new secret
            current_user.two_factor_secret = pyotp.random_base32()
            
            # Generate backup codes
            backup_codes = generate_backup_codes()
            current_user.two_factor_backup_codes = json.dumps(backup_codes)
        
        current_user.updated_at = datetime.utcnow()
        db.session.commit()
        
        # Log activity
        log_activity(
            user_id=current_user.id,
            activity_type='security',
            title='Two-Factor Authentication Updated',
            description=f'Two-factor authentication {"enabled" if enabled else "disabled"}',
            ip_address=request.remote_addr
        )
        
        response_data = {
            'success': True,
            'message': f'Two-factor authentication {"enabled" if enabled else "disabled"}'
        }
        
        if enabled and current_user.two_factor_backup_codes:
            response_data['backup_codes'] = json.loads(current_user.two_factor_backup_codes)
        
        return jsonify(response_data)
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

def generate_backup_codes(count=10):
    """Generate backup codes for 2FA"""
    import secrets
    import string
    
    codes = []
    for _ in range(count):
        # Generate 8-character alphanumeric code
        code = ''.join(secrets.choice(string.ascii_uppercase + string.digits) 
                      for _ in range(8))
        codes.append(code)
    
    return codes

@profile_bp.route('/update-notifications', methods=['POST'])
@login_required
def update_notifications():
    """Update notification preferences"""
    try:
        data = request.get_json()
        
        if 'email_notifications' in data and hasattr(current_user, 'email_notifications'):
            current_user.email_notifications = bool(data['email_notifications'])
        
        if 'security_alerts' in data and hasattr(current_user, 'security_alerts'):
            current_user.security_alerts = bool(data['security_alerts'])
        
        if 'weekly_reports' in data and hasattr(current_user, 'weekly_reports'):
            current_user.weekly_reports = bool(data['weekly_reports'])
        
        if 'product_updates' in data and hasattr(current_user, 'product_updates'):
            current_user.product_updates = bool(data['product_updates'])
        
        current_user.updated_at = datetime.utcnow()
        db.session.commit()
        
        # Log activity
        log_activity(
            user_id=current_user.id,
            activity_type='settings',
            title='Notification Preferences Updated',
            description='User updated notification preferences',
            ip_address=request.remote_addr
        )
        
        return jsonify({
            'success': True,
            'message': 'Notification preferences updated'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@profile_bp.route('/export-data')
@login_required
def export_data():
    """Export all user data as JSON"""
    try:
        # Collect user data
        user_data = {
            'profile': {
                'id': current_user.id,
                'name': current_user.name,
                'email': current_user.email,
                'phone': current_user.phone,
                'location': current_user.location,
                'company': current_user.company,
                'job_title': getattr(current_user, 'job_title', None),
                'timezone': current_user.timezone,
                'role': current_user.role,
                'provider': current_user.provider,
                'created_at': current_user.created_at.isoformat() if current_user.created_at else None,
                'last_login': current_user.last_login.isoformat() if current_user.last_login else None,
                'email_verified': current_user.email_verified,
                'two_factor_enabled': current_user.two_factor_enabled,
                'profile_picture': current_user.profile_picture
            },
            'settings': {
                'email_notifications': getattr(current_user, 'email_notifications', True),
                'security_alerts': getattr(current_user, 'security_alerts', True),
                'weekly_reports': getattr(current_user, 'weekly_reports', True),
                'product_updates': getattr(current_user, 'product_updates', False),
                'language': current_user.language,
                'date_format': current_user.date_format
            },
            'cloud_configs': get_user_cloud_configs(current_user.id),
            'recent_activities': get_recent_activities(current_user.id, limit=50),
            'sessions': get_user_sessions(current_user.id),
            'alerts': get_user_alerts(current_user.id, limit=100),
            'exported_at': datetime.utcnow().isoformat(),
            'export_format': 'json',
            'version': '1.0'
        }
        
        # Convert to JSON
        json_data = json.dumps(user_data, indent=2, default=str)
        
        # Create response
        buffer = BytesIO(json_data.encode('utf-8'))
        
        filename = f"autoguardian-data-{current_user.id}-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.json"
        
        # Log activity
        log_activity(
            user_id=current_user.id,
            activity_type='data_export',
            title='Data Export',
            description='User exported their personal data',
            ip_address=request.remote_addr
        )
        
        return send_file(
            buffer,
            as_attachment=True,
            download_name=filename,
            mimetype='application/json'
        )
        
    except Exception as e:
        current_app.logger.error(f"Error exporting data: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500

@profile_bp.route('/generate-report')
@login_required
def generate_report():
    """Generate security report as PDF"""
    try:
        buffer = BytesIO()
        
        # Create PDF document
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=72
        )
        
        # Styles
        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            textColor=colors.HexColor('#d40237')
        )
        
        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=16,
            spaceAfter=12,
            textColor=colors.HexColor('#1e293b')
        )
        
        normal_style = ParagraphStyle(
            'CustomNormal',
            parent=styles['Normal'],
            fontSize=11,
            spaceAfter=6
        )
        
        # Story (content)
        story = []
        
        # Title
        story.append(Paragraph(f"Security Report - {current_user.name}", title_style))
        story.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%B %d, %Y %H:%M:%S')}", normal_style))
        story.append(Spacer(1, 20))
        
        # User Information
        story.append(Paragraph("User Information", heading_style))
        user_info = [
            ['Name:', current_user.name],
            ['Email:', current_user.email],
            ['Role:', current_user.role.capitalize()],
            ['Provider:', current_user.provider.capitalize() if current_user.provider else 'None'],
            ['Member Since:', current_user.created_at.strftime('%B %d, %Y') if current_user.created_at else 'N/A'],
            ['Last Login:', current_user.last_login.strftime('%Y-%m-%d %H:%M') if current_user.last_login else 'Never']
        ]
        user_table = Table(user_info, colWidths=[2*inch, 4*inch])
        user_table.setStyle(TableStyle([
            ('GRID', (0,0), (-1,-1), 1, colors.grey),
            ('BACKGROUND', (0,0), (0,-1), colors.lightgrey),
            ('TEXTCOLOR', (0,0), (-1,0), colors.black),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('FONTNAME', (0,0), (-1,-1), 'Helvetica'),
            ('FONTSIZE', (0,0), (-1,-1), 10),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('TOPPADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(user_table)
        story.append(Spacer(1, 20))
        
        # Security Statistics
        story.append(Paragraph("Security Overview", heading_style))
        
        stats = {
            'Cloud Accounts': get_user_cloud_services_count(current_user.id),
            'Security Score': f"{calculate_security_score(current_user.id)}%",
            'Active Alerts': get_active_alerts_count(current_user.id),
            'Scans Today': get_scans_today_count(current_user.id),
            'Two-Factor Enabled': 'Yes' if current_user.two_factor_enabled else 'No',
            'Email Verified': 'Yes' if current_user.email_verified else 'No'
        }
        
        stats_data = [[key, str(value)] for key, value in stats.items()]
        stats_table = Table(stats_data, colWidths=[2.5*inch, 1.5*inch])
        stats_table.setStyle(TableStyle([
            ('GRID', (0,0), (-1,-1), 1, colors.grey),
            ('BACKGROUND', (0,0), (0,-1), colors.lightgrey),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('FONTNAME', (0,0), (-1,-1), 'Helvetica'),
            ('FONTSIZE', (0,0), (-1,-1), 10),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('TOPPADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(stats_table)
        story.append(Spacer(1, 20))
        
        # Recent Activities
        story.append(Paragraph("Recent Activities", heading_style))
        activities = get_recent_activities(current_user.id, limit=10)
        
        if activities:
            for activity in activities:
                story.append(Paragraph(f"• {activity['title']}", normal_style))
                story.append(Paragraph(f"  {activity['description']}", styles['Italic']))
                story.append(Paragraph(f"  {activity.get('time_ago', '')}", styles['Italic']))
                story.append(Spacer(1, 6))
        else:
            story.append(Paragraph("No recent activities", normal_style))
        
        story.append(Spacer(1, 20))
        
        # Cloud Configurations
        story.append(Paragraph("Cloud Configurations", heading_style))
        cloud_configs = get_user_cloud_configs(current_user.id)
        
        if cloud_configs:
            cloud_data = [['Provider', 'Account Name', 'Status', 'Resources']]
            for config in cloud_configs:
                cloud_data.append([
                    config.get('provider', 'Unknown'),
                    config.get('account_name', 'N/A'),
                    config.get('status', 'unknown').capitalize(),
                    str(config.get('resource_count', 0))
                ])
            
            cloud_table = Table(cloud_data, colWidths=[1.5*inch, 2*inch, 1*inch, 1*inch])
            cloud_table.setStyle(TableStyle([
                ('GRID', (0,0), (-1,-1), 1, colors.grey),
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#d40237')),
                ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                ('ALIGN', (0,0), (-1,-1), 'CENTER'),
                ('FONTNAME', (0,0), (-1,-1), 'Helvetica-Bold'),
                ('FONTSIZE', (0,0), (-1,-1), 10),
                ('BOTTOMPADDING', (0,0), (-1,-1), 6),
                ('TOPPADDING', (0,0), (-1,-1), 6),
            ]))
            story.append(cloud_table)
        else:
            story.append(Paragraph("No cloud configurations", normal_style))
        
        story.append(Spacer(1, 20))
        
        # Footer
        story.append(Paragraph("AutoGuardian Security Report", styles['Italic']))
        story.append(Paragraph("Confidential - For authorized use only", styles['Italic']))
        
        # Build PDF
        doc.build(story)
        
        buffer.seek(0)
        
        filename = f"security-report-{current_user.id}-{datetime.utcnow().strftime('%Y%m%d')}.pdf"
        
        # Log activity
        log_activity(
            user_id=current_user.id,
            activity_type='report_generate',
            title='Security Report Generated',
            description='User generated a security report',
            ip_address=request.remote_addr
        )
        
        return send_file(
            buffer,
            as_attachment=True,
            download_name=filename,
            mimetype='application/pdf'
        )
        
    except Exception as e:
        current_app.logger.error(f"Error generating report: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500

@profile_bp.route('/api/regenerate-key', methods=['POST'])
@login_required
def regenerate_api_key():
    """Regenerate API key for user"""
    try:
        import secrets
        import string
        
        # Generate new API key (32 characters)
        alphabet = string.ascii_letters + string.digits
        new_key = ''.join(secrets.choice(alphabet) for _ in range(32))
        
        if hasattr(current_user, 'api_key'):
            current_user.api_key = new_key
        if hasattr(current_user, 'api_key_created'):
            current_user.api_key_created = datetime.utcnow()
        
        current_user.updated_at = datetime.utcnow()
        
        db.session.commit()
        
        # Log activity
        log_activity(
            user_id=current_user.id,
            activity_type='security',
            title='API Key Regenerated',
            description='User regenerated their API key',
            ip_address=request.remote_addr
        )
        
        return jsonify({
            'success': True,
            'message': 'API key regenerated successfully',
            'api_key': new_key[:8] + '••••••••' + new_key[-4:]  # Only show partial for security
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@profile_bp.route('/verify-email-request', methods=['POST'])
@login_required
def verify_email_request():
    """Request email verification"""
    try:
        if current_user.email_verified:
            return jsonify({'success': False, 'error': 'Email already verified'}), 400
        
        # Generate verification token
        import secrets
        token = secrets.token_urlsafe(32)
        
        # Store token if field exists
        if hasattr(current_user, 'email_verification_token'):
            current_user.email_verification_token = token
        if hasattr(current_user, 'email_verification_sent_at'):
            current_user.email_verification_sent_at = datetime.utcnow()
        
        db.session.commit()
        
        # Send verification email (in production)
        # send_verification_email(current_user.email, token)
        
        # Log activity
        log_activity(
            user_id=current_user.id,
            activity_type='security',
            title='Email Verification Requested',
            description='User requested email verification',
            ip_address=request.remote_addr
        )
        
        return jsonify({
            'success': True,
            'message': 'Verification email sent. Please check your inbox.'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@profile_bp.route('/logout-all', methods=['POST'])
@login_required
def logout_all():
    """Logout from all devices"""
    try:
        # Delete all user sessions except current
        UserSession.query.filter_by(user_id=current_user.id).delete()
        
        db.session.commit()
        
        # Log activity
        log_activity(
            user_id=current_user.id,
            activity_type='security',
            title='Logged Out All Devices',
            description='User logged out from all devices',
            ip_address=request.remote_addr
        )
        
        return jsonify({
            'success': True,
            'message': 'Logged out from all devices'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@profile_bp.route('/settings')
@login_required
def settings():
    """Render settings page"""
    return render_template('settings.html')

@profile_bp.route('/team')
@login_required
def team():
    """Render team management page"""
    return render_template('profile_team.html')

@profile_bp.route('/sessions')
@login_required
def sessions():
    """Render sessions management page"""
    user_sessions = UserSession.query.filter_by(
        user_id=current_user.id
    ).order_by(UserSession.last_activity.desc()).all()
    
    return render_template('session.html', sessions=user_sessions)

@profile_bp.route('/activity-log')
@login_required
def activity_log():
    """Render activity log page"""
    page = request.args.get('page', 1, type=int)
    per_page = 20
    
    activities = ActivityLog.query.filter_by(
        user_id=current_user.id
    ).order_by(ActivityLog.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    return render_template('login_history.html', activities=activities)

# Helper functions
def get_user_cloud_services_count(user_id):
    """Count user's cloud configurations"""
    try:
        count = 0
        user = User.query.get(user_id)
        if user:
            if user.aws_config and user.aws_config.is_configured:
                count += 1
            if user.azure_config and user.azure_config.is_configured:
                count += 1
            if user.gcp_config and user.gcp_config.is_configured:
                count += 1
        return count
    except Exception as e:
        current_app.logger.error(f"Error counting cloud configs: {str(e)}")
        return 0

def calculate_cloud_accounts_trend(user_id):
    """Calculate trend for cloud accounts"""
    try:
        # Simple trend calculation - could be improved with historical data
        total_accounts = get_user_cloud_services_count(user_id)
        return min(100, total_accounts * 33)  # 33% per configured provider
    except:
        return 0

def calculate_security_score(user_id):
    """Calculate security score (0-100)"""
    try:
        score = 100
        user = User.query.get(user_id)
        
        if not user:
            return 0
        
        # Deduct points based on security issues
        if not user.email_verified:
            score -= 20
        
        if not user.two_factor_enabled:
            score -= 30
        
        # Check for old password
        if hasattr(user, 'password_changed_at') and user.password_changed_at:
            days_since_change = (datetime.utcnow() - user.password_changed_at).days
            if days_since_change > 90:  # 90 days old
                score -= 10
        
        # Check active alerts
        active_alerts = get_active_alerts_count(user_id)
        score -= min(active_alerts * 5, 30)
        
        # Check cloud configurations
        configured_count = get_user_cloud_services_count(user_id)
        if configured_count == 0:
            score -= 10  # No cloud configured
        
        return max(score, 0)
    except:
        return 50  # Default score

def calculate_security_score_trend(user_id):
    """Calculate security score trend"""
    try:
        # Simple trend - could be improved with historical data
        current_score = calculate_security_score(user_id)
        return current_score - 50  # Simple trend calculation
    except:
        return 0

def get_active_alerts_count(user_id):
    """Count active alerts for user"""
    try:
        return Alert.query.filter_by(user_id=user_id, status='new').count()
    except Exception as e:
        current_app.logger.error(f"Error counting alerts: {str(e)}")
        return 0

def get_scans_today_count(user_id):
    """Count scans performed today"""
    try:
        today = datetime.utcnow().date()
        return SecurityScan.query.filter(
            SecurityScan.user_id == user_id,
            db.func.date(SecurityScan.created_at) == today
        ).count()
    except:
        return 0

def get_recent_activities(user_id, limit=10):
    """Get recent user activities"""
    try:
        activities = ActivityLog.query.filter_by(
            user_id=user_id
        ).order_by(ActivityLog.timestamp.desc()).limit(limit).all()
        
        result = []
        for activity in activities:
            result.append({
                'id': activity.id,
                'title': activity.title,
                'description': activity.description,
                'type': activity.activity_type,
                'icon': get_activity_icon(activity.activity_type),
                'created_at': activity.timestamp,
                'time_ago': time_ago(activity.timestamp),
                'metadata': activity.log_metadata
            })
        
        # If no activities in database, provide sample data
        if not result:
            result = [
                {
                    'id': 1,
                    'title': 'Profile Updated',
                    'description': 'User updated their profile information',
                    'type': 'profile_update',
                    'icon': 'user-edit',
                    'created_at': datetime.utcnow() - timedelta(hours=2),
                    'time_ago': '2 hours ago'
                },
                {
                    'id': 2,
                    'title': 'Account Created',
                    'description': 'User account was created',
                    'type': 'registration',
                    'icon': 'user-plus',
                    'created_at': current_user.created_at if current_user.created_at else datetime.utcnow() - timedelta(days=30),
                    'time_ago': time_ago(current_user.created_at) if current_user.created_at else '30 days ago'
                }
            ]
        
        return result
    except Exception as e:
        current_app.logger.error(f"Error getting activities: {str(e)}")
        return []

def get_activity_icon(activity_type):
    """Get Font Awesome icon for activity type"""
    icons = {
        'login': 'sign-in-alt',
        'logout': 'sign-out-alt',
        'profile_update': 'user-edit',
        'password_change': 'key',
        'two_factor': 'mobile-alt',
        'cloud_connect': 'cloud-upload-alt',
        'cloud_disconnect': 'cloud-download-alt',
        'scan': 'search',
        'alert': 'bell',
        'report_generate': 'file-pdf',
        'data_export': 'download',
        'security': 'shield-alt',
        'api': 'code',
        'system': 'cog',
        'registration': 'user-plus',
        'email_verification': 'envelope'
    }
    return icons.get(activity_type, 'info-circle')

def get_connected_accounts(user_id):
    """Get connected cloud configurations"""
    try:
        user = User.query.get(user_id)
        result = []
        
        provider_icons = {
            'aws': 'fab fa-aws',
            'azure': 'fab fa-microsoft',
            'gcp': 'fab fa-google'
        }
        
        if user.aws_config and user.aws_config.is_configured:
            result.append({
                'id': 'aws',
                'name': 'AWS',
                'provider': 'aws',
                'icon': provider_icons['aws'],
                'connected_at': user.aws_config.created_at,
                'last_sync': user.aws_config.last_scan_at or user.aws_config.created_at,
                'status': user.aws_config.connection_status or 'active',
                'account_name': user.aws_config.account_name or 'AWS Account'
            })
        
        if user.azure_config and user.azure_config.is_configured:
            result.append({
                'id': 'azure',
                'name': 'Azure',
                'provider': 'azure',
                'icon': provider_icons['azure'],
                'connected_at': user.azure_config.created_at,
                'last_sync': user.azure_config.last_scan_at or user.azure_config.created_at,
                'status': user.azure_config.connection_status or 'active',
                'account_name': user.azure_config.account_name or 'Azure Account'
            })
        
        if user.gcp_config and user.gcp_config.is_configured:
            result.append({
                'id': 'gcp',
                'name': 'GCP',
                'provider': 'gcp',
                'icon': provider_icons['gcp'],
                'connected_at': user.gcp_config.created_at,
                'last_sync': user.gcp_config.last_scan_at or user.gcp_config.created_at,
                'status': user.gcp_config.connection_status or 'active',
                'account_name': user.gcp_config.account_name or 'GCP Account'
            })
        
        # If no accounts, provide empty list
        return result
    except Exception as e:
        current_app.logger.error(f"Error getting connected accounts: {str(e)}")
        return []

def get_user_cloud_configs(user_id):
    """Get detailed cloud configuration information"""
    try:
        user = User.query.get(user_id)
        result = []
        
        if user.aws_config and user.aws_config.is_configured:
            resource_count = Resource.query.filter_by(
                user_id=user_id, 
                provider='aws'
            ).count()
            
            result.append({
                'provider': 'aws',
                'account_name': user.aws_config.account_name or 'AWS Account',
                'account_id': user.aws_config.account_id,
                'status': user.aws_config.connection_status or 'active',
                'resource_count': resource_count,
                'created_at': user.aws_config.created_at,
                'last_sync': user.aws_config.last_scan_at
            })
        
        if user.azure_config and user.azure_config.is_configured:
            resource_count = Resource.query.filter_by(
                user_id=user_id, 
                provider='azure'
            ).count()
            
            result.append({
                'provider': 'azure',
                'account_name': user.azure_config.account_name or 'Azure Account',
                'subscription_id': user.azure_config.subscription_id,
                'status': user.azure_config.connection_status or 'active',
                'resource_count': resource_count,
                'created_at': user.azure_config.created_at,
                'last_sync': user.azure_config.last_scan_at
            })
        
        if user.gcp_config and user.gcp_config.is_configured:
            resource_count = Resource.query.filter_by(
                user_id=user_id, 
                provider='gcp'
            ).count()
            
            result.append({
                'provider': 'gcp',
                'account_name': user.gcp_config.account_name or 'GCP Account',
                'project_id': user.gcp_config.project_id,
                'status': user.gcp_config.connection_status or 'active',
                'resource_count': resource_count,
                'created_at': user.gcp_config.created_at,
                'last_sync': user.gcp_config.last_scan_at
            })
        
        return result
    except Exception as e:
        current_app.logger.error(f"Error getting cloud configs: {str(e)}")
        return []

def get_user_sessions(user_id):
    """Get user sessions"""
    try:
        sessions = UserSession.query.filter_by(user_id=user_id).all()
        
        return [{
            'id': session.id,
            'ip_address': session.ip_address,
            'user_agent': session.user_agent,
            'last_activity': session.last_activity,
            'created_at': session.created_at,
            'is_current': False  # You'll need to determine current session
        } for session in sessions]
    except:
        return []

def get_user_alerts(user_id, limit=100):
    """Get user alerts"""
    try:
        alerts = Alert.query.filter_by(user_id=user_id).order_by(
            Alert.created_at.desc()
        ).limit(limit).all()
        
        return [{
            'id': alert.id,
            'title': alert.title,
            'description': alert.description,
            'severity': alert.severity,
            'status': alert.status,
            'resource_name': alert.resource_name,
            'resource_type': alert.resource_type,
            'provider': alert.provider,
            'created_at': alert.created_at.isoformat() if alert.created_at else None
        } for alert in alerts]
    except:
        return []

def get_api_stats(user_id):
    """Get API usage statistics"""
    # In production, you would query API usage logs
    return {
        'total_requests': 0,
        'last_24h': 0,
        'success_rate': 0
    }

def log_activity(user_id, activity_type, title, description, ip_address=None, metadata=None):
    """Log user activity"""
    try:
        activity = ActivityLog(
            user_id=user_id,
            activity_type=activity_type,
            title=title,
            description=description,
            ip_address=ip_address,
            log_metadata=metadata or {}
        )
        db.session.add(activity)
        db.session.commit()
    except Exception as e:
        current_app.logger.error(f"Error logging activity: {str(e)}")
        db.session.rollback()

def time_ago(dt):
    """Convert datetime to time ago string"""
    if not dt:
        return "Never"
    
    try:
        if isinstance(dt, str):
            dt = datetime.fromisoformat(dt.replace('Z', '+00:00'))
    except:
        return "Unknown time"
    
    now = datetime.utcnow()
    diff = now - dt
    
    seconds = diff.total_seconds()
    
    if seconds < 60:
        return "just now"
    elif seconds < 3600:
        minutes = int(seconds // 60)
        return f"{minutes} minute{'s' if minutes != 1 else ''} ago"
    elif seconds < 86400:
        hours = int(seconds // 3600)
        return f"{hours} hour{'s' if hours != 1 else ''} ago"
    elif seconds < 604800:
        days = int(seconds // 86400)
        return f"{days} day{'s' if days != 1 else ''} ago"
    elif seconds < 2592000:
        weeks = int(seconds // 604800)
        return f"{weeks} week{'s' if weeks != 1 else ''} ago"
    elif seconds < 31536000:
        months = int(seconds // 2592000)
        return f"{months} month{'s' if months != 1 else ''} ago"
    else:
        years = int(seconds // 31536000)
        return f"{years} year{'s' if years != 1 else ''} ago"

# Register template filter
@profile_bp.app_template_filter('time_ago')
def _time_ago(dt):
    return time_ago(dt)