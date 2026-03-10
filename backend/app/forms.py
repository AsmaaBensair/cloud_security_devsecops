# forms.py - Version finale avec tes données exactes en placeholders

from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField, RadioField, SelectField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Email, EqualTo, Length, ValidationError, Optional
import re

class RegisterForm(FlaskForm):
    """Formulaire d'inscription avec choix du provider cloud"""
    name = StringField('Full Name', validators=[
        DataRequired(message='Full name is required'),
        Length(min=2, max=100, message='Name must be between 2 and 100 characters')
    ])
    
    email = StringField('Email', validators=[
        DataRequired(message='Email is required'),
        Email(message='Please enter a valid email address'),
        Length(max=150, message='Email cannot exceed 150 characters')
    ])
    
    phone = StringField('Phone Number', validators=[
        Optional(),
        Length(max=20, message='Phone number cannot exceed 20 characters')
    ])
    
    company = StringField('Company', validators=[
        Optional(),
        Length(max=150, message='Company name cannot exceed 150 characters')
    ])
    
    password = PasswordField('Password', validators=[
        DataRequired(message='Password is required'),
        Length(min=8, message='Password must be at least 8 characters long'),
    ])
    
    confirm_password = PasswordField('Confirm Password', validators=[
        DataRequired(message='Please confirm your password'),
        EqualTo('password', message='Passwords must match')
    ])
    
    cloud_provider = RadioField('Cloud Provider', 
        choices=[
            ('aws', 'AWS - Amazon Web Services'),
            ('azure', 'Azure - Microsoft Azure'),
            ('gcp', 'GCP - Google Cloud Platform')
        ], 
        default='aws',
        validators=[DataRequired(message='Please select a cloud provider')]
    )
    
    accept_tos = BooleanField('I accept Terms of Service', 
        validators=[DataRequired(message='You must accept the Terms of Service')]
    )
    
    def validate_password(self, field):
        """Validation personnalisée du mot de passe"""
        password = field.data
        
        errors = []
        
        if len(password) < 8:
            errors.append('at least 8 characters')
        
        if not re.search(r'[A-Z]', password):
            errors.append('at least one uppercase letter')
        
        if not re.search(r'[a-z]', password):
            errors.append('at least one lowercase letter')
        
        if not re.search(r'\d', password):
            errors.append('at least one number')
        
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            errors.append('at least one special character')
        
        if errors:
            raise ValidationError(f'Password must contain: {", ".join(errors)}')

class LoginForm(FlaskForm):
    """Formulaire de connexion"""
    email = StringField('Email', validators=[
        DataRequired(message='Email is required'),
        Email(message='Please enter a valid email address')
    ])
    
    password = PasswordField('Password', validators=[
        DataRequired(message='Password is required')
    ])
    
    remember = BooleanField('Remember me')

class ProfileForm(FlaskForm):
    """Formulaire de profil utilisateur"""
    name = StringField('Full Name', validators=[
        DataRequired(message='Full name is required'),
        Length(min=2, max=100)
    ])
    
    email = StringField('Email', validators=[
        DataRequired(), 
        Email()
    ])
    
    phone = StringField('Phone Number', validators=[
        Optional(),
        Length(max=20)
    ])
    
    company = StringField('Company', validators=[
        Optional(),
        Length(max=150)
    ])
    
    location = StringField('Location', validators=[
        Optional(),
        Length(max=100)
    ])
    
    timezone = SelectField('Timezone', choices=[
        ('UTC-12:00', 'UTC-12:00'),
        ('UTC-11:00', 'UTC-11:00'),
        ('UTC-08:00', 'UTC-08:00 (PST)'),
        ('UTC-05:00', 'UTC-05:00 (EST)'),
        ('UTC+00:00', 'UTC+00:00 (GMT)'),
        ('UTC+01:00', 'UTC+01:00 (CET)'),
        ('UTC+02:00', 'UTC+02:00 (EET)'),
        ('UTC+03:00', 'UTC+03:00 (MSK)'),
        ('UTC+05:30', 'UTC+05:30 (IST)'),
        ('UTC+08:00', 'UTC+08:00 (CST)'),
        ('UTC+09:00', 'UTC+09:00 (JST)'),
        ('UTC+10:00', 'UTC+10:00 (AEST)')
    ], default='UTC+00:00')
    
    language = SelectField('Language', choices=[
        ('en', 'English'),
        ('fr', 'Français'),
        ('es', 'Español'),
        ('de', 'Deutsch'),
        ('it', 'Italiano'),
        ('pt', 'Português'),
        ('nl', 'Nederlands'),
        ('pl', 'Polski'),
        ('ru', 'Русский'),
        ('ja', '日本語'),
        ('zh', '中文'),
        ('ar', 'العربية')
    ], default='en')
    
    date_format = SelectField('Date Format', choices=[
        ('MM/DD/YYYY', 'MM/DD/YYYY (US)'),
        ('DD/MM/YYYY', 'DD/MM/YYYY (EU)'),
        ('YYYY-MM-DD', 'YYYY-MM-DD (ISO)')
    ], default='MM/DD/YYYY')

class ChangePasswordForm(FlaskForm):
    """Formulaire de changement de mot de passe"""
    current_password = PasswordField('Current Password', validators=[
        DataRequired(message='Current password is required')
    ])
    
    new_password = PasswordField('New Password', validators=[
        DataRequired(message='New password is required'),
        Length(min=8, message='Password must be at least 8 characters long')
    ])
    
    confirm_password = PasswordField('Confirm New Password', validators=[
        DataRequired(message='Please confirm your new password'),
        EqualTo('new_password', message='Passwords must match')
    ])
    
    def validate_new_password(self, field):
        """Validation du nouveau mot de passe"""
        password = field.data
        errors = []
        
        if not re.search(r'[A-Z]', password):
            errors.append('at least one uppercase letter')
        if not re.search(r'[a-z]', password):
            errors.append('at least one lowercase letter')
        if not re.search(r'\d', password):
            errors.append('at least one number')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            errors.append('at least one special character')
        
        if errors:
            raise ValidationError(f'Password must contain: {", ".join(errors)}')

# =========================================================
# AWS SETUP FORM
# =========================================================

class AWSSetupForm(FlaskForm):
    """Formulaire de configuration AWS"""
    account_name = StringField('Account Name', validators=[
        DataRequired(message='Account name is required'),
        Length(max=100)
    ], default='AWS Account')
    
    auth_method = RadioField('Authentication Method', choices=[
        ('access_key', 'Access Key'),
        ('iam_role', 'IAM Role (Cross-account)')
    ], default='access_key')
    
    # Access Key fields
    access_key = StringField('Access Key ID', validators=[
        Optional(),
        Length(min=16, max=128)
    ])
    
    secret_key = PasswordField('Secret Access Key', validators=[
        Optional(),
        Length(min=16, max=128)
    ])
    
    default_region = SelectField('Default Region', choices=[
        ('us-east-1', 'US East (N. Virginia)'),
        ('us-east-2', 'US East (Ohio)'),
        ('us-west-1', 'US West (N. California)'),
        ('us-west-2', 'US West (Oregon)'),
        ('af-south-1', 'Africa (Cape Town)'),
        ('ap-east-1', 'Asia Pacific (Hong Kong)'),
        ('ap-south-1', 'Asia Pacific (Mumbai)'),
        ('ap-northeast-1', 'Asia Pacific (Tokyo)'),
        ('ap-northeast-2', 'Asia Pacific (Seoul)'),
        ('ap-southeast-1', 'Asia Pacific (Singapore)'),
        ('ap-southeast-2', 'Asia Pacific (Sydney)'),
        ('ca-central-1', 'Canada (Central)'),
        ('eu-central-1', 'Europe (Frankfurt)'),
        ('eu-west-1', 'Europe (Ireland)'),
        ('eu-west-2', 'Europe (London)'),
        ('eu-west-3', 'Europe (Paris)'),
        ('eu-north-1', 'Europe (Stockholm)'),
        ('me-south-1', 'Middle East (Bahrain)'),
        ('sa-east-1', 'South America (São Paulo)')
    ], default='us-east-1')
    
    # IAM Role fields
    role_arn = StringField('Role ARN', validators=[
        Optional(),
        Length(max=255)
    ])
    
    external_id = StringField('External ID', validators=[
        Optional(),
        Length(max=100)
    ])
    
    # Scan configuration
    scan_all_regions = BooleanField('Scan All Regions', default=True)
    
    # Hidden field for selected regions (handled by JavaScript)
    selected_regions = StringField('Selected Regions', validators=[Optional()])
    
    confirm_permissions = BooleanField('I have assigned the required permissions', 
        validators=[DataRequired(message='You must confirm permissions')])
    
    def validate(self, extra_validators=None):
        """Validation conditionnelle basée sur la méthode d'authentification"""
        if not super().validate():
            return False
        
        if self.auth_method.data == 'access_key':
            if not self.access_key.data:
                self.access_key.errors.append('Access Key ID is required')
                return False
            if not self.secret_key.data:
                self.secret_key.errors.append('Secret Access Key is required')
                return False
            
            # Validate Access Key format
            if not (self.access_key.data.startswith('AKIA') or self.access_key.data.startswith('ASIA')):
                self.access_key.errors.append('Invalid Access Key ID format')
                return False
        
        else:  # iam_role
            if not self.role_arn.data:
                self.role_arn.errors.append('Role ARN is required')
                return False
            
            # Validate ARN format
            if not self.role_arn.data.startswith('arn:aws:iam::'):
                self.role_arn.errors.append('Invalid Role ARN format')
                return False
        
        return True

# =========================================================
# AZURE SETUP FORM - AVEC TES DONNÉES EXACTES
# =========================================================

import re
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField
from wtforms.validators import DataRequired, Length, ValidationError, Optional


class AzureSetupForm(FlaskForm):
    """Azure Configuration Form — STRICT UUID FORMAT"""

    # =============================
    # BASIC INFO
    # =============================
    account_name = StringField(
        "Account Name",
        validators=[DataRequired(), Length(max=100)],
        default="Azure Account"
    )

    # =============================
    # AZURE IDS
    # =============================
    UUID_PATTERN = re.compile(
        r"^[0-9a-f]{8}-"
        r"[0-9a-f]{4}-"
        r"[0-9a-f]{4}-"
        r"[0-9a-f]{4}-"
        r"[0-9a-f]{12}$",
        re.I
    )

    subscription_id = StringField(
        "Subscription ID",
        validators=[DataRequired()],
        render_kw={
            "class": "form-control uuid-field",
            "maxlength": "36",
            "placeholder": "6fb899ad-e4c5-4a98-8d98-3bafc19f2375"
        }
    )

    tenant_id = StringField(
        "Tenant ID",
        validators=[DataRequired()],
        render_kw={
            "class": "form-control uuid-field",
            "maxlength": "36",
            "placeholder": "dc59e38c-4977-406f-bdd1-9ebbabbd387e"
        }
    )

    client_id = StringField(
        "Client ID",
        validators=[DataRequired()],
        render_kw={
            "class": "form-control uuid-field",
            "maxlength": "36",
            "placeholder": "71964b92-bb91-4214-b2a4-a8dc556e0c44"
        }
    )

    client_secret = PasswordField(
        "Client Secret",
        validators=[DataRequired(), Length(min=16, max=128)]
    )

    scan_all_locations = BooleanField("Scan All Locations", default=True)
    selected_locations = StringField(validators=[Optional()])
    confirm_permissions = BooleanField(
        "I have assigned the required permissions",
        validators=[DataRequired()]
    )

    # =============================
    # UUID NORMALIZER
    # =============================
    def _normalize_uuid(self, value: str):
        if not value:
            return value

        # remove spaces + invalid chars
        hex_only = re.sub(r"[^0-9a-fA-F]", "", value)

        # rebuild UUID automatically
        if len(hex_only) == 32:
            return (
                f"{hex_only[0:8]}-"
                f"{hex_only[8:12]}-"
                f"{hex_only[12:16]}-"
                f"{hex_only[16:20]}-"
                f"{hex_only[20:32]}"
            ).lower()

        return value.lower().strip()

    # =============================
    # UUID VALIDATION
    # =============================
    def _validate_uuid(self, field, name):
        normalized = self._normalize_uuid(field.data)
        field.data = normalized

        if not self.UUID_PATTERN.match(normalized):
            raise ValidationError(
                f"{name} must follow format: "
                "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
            )

    def validate_subscription_id(self, field):
        self._validate_uuid(field, "Subscription ID")

    def validate_tenant_id(self, field):
        self._validate_uuid(field, "Tenant ID")

    def validate_client_id(self, field):
        self._validate_uuid(field, "Client ID")

    def validate_client_secret(self, field):
        secret = field.data.strip()

        if " " in secret:
            raise ValidationError("Client secret must not contain spaces.")

        field.data = secret

# =========================================================
# GCP SETUP FORM
# =========================================================

class GCPSetupForm(FlaskForm):
    """Formulaire de configuration GCP"""
    account_name = StringField('Account Name', validators=[
        DataRequired(message='Account name is required'),
        Length(max=100)
    ], default='GCP Account')
    
    project_id = StringField('Project ID', validators=[
        DataRequired(message='Project ID is required'),
        Length(min=6, max=30)
    ])
    
    # Service account JSON (can be pasted or uploaded)
    service_account_json = TextAreaField('Service Account JSON', validators=[
        DataRequired(message='Service Account JSON is required')
    ], render_kw={'rows': 10, 'placeholder': 'Paste your service account JSON here...'})
    
    # Scan configuration
    scan_all_zones = BooleanField('Scan All Zones', default=True)
    
    # Hidden field for selected zones
    selected_zones = StringField('Selected Zones', validators=[Optional()])
    
    confirm_permissions = BooleanField('I have assigned the required permissions', 
        validators=[DataRequired(message='You must confirm permissions')])
    
    def validate_project_id(self, field):
        """Validate GCP Project ID format"""
        project_id = field.data
        pattern = r'^[a-z][a-z0-9-]{4,28}[a-z0-9]$'
        if not re.match(pattern, project_id):
            raise ValidationError('Invalid Project ID format. Must be 6-30 characters, lowercase letters, numbers, and hyphens only (cannot start or end with hyphen)')
    
    def validate_service_account_json(self, field):
        """Validate JSON format (basic check)"""
        import json
        try:
            data = json.loads(field.data)
            required_fields = ['type', 'project_id', 'private_key_id', 'private_key', 'client_email', 'client_id']
            missing = [f for f in required_fields if f not in data]
            if missing:
                raise ValidationError(f'Missing required fields: {", ".join(missing)}')
            if data.get('type') != 'service_account':
                raise ValidationError('Type must be "service_account"')
        except json.JSONDecodeError:
            raise ValidationError('Invalid JSON format')

# =========================================================
# NOTIFICATION & API FORMS
# =========================================================

class NotificationForm(FlaskForm):
    """Formulaire de notification"""
    email_alerts = BooleanField('Email alerts')
    sms_alerts = BooleanField('SMS alerts')
    push_alerts = BooleanField('Push notifications')
    
    alert_severity = SelectField('Minimum severity for alerts', choices=[
        ('critical', 'Critical only'),
        ('high', 'High and above'),
        ('medium', 'Medium and above'),
        ('low', 'All alerts')
    ], default='medium')
    
    daily_summary = BooleanField('Daily summary email', default=True)
    
    submit = SubmitField('Save notification settings')

class APIForm(FlaskForm):
    """Formulaire de gestion API"""
    key_name = StringField('Key Name', validators=[
        DataRequired(message='Key name is required'),
        Length(min=3, max=50)
    ])
    
    permissions = SelectField('Permissions', choices=[
        ('read_only', 'Read Only'),
        ('read_write', 'Read & Write'),
        ('full_access', 'Full Access')
    ], default='read_only')
    
    expires_in = SelectField('Expires In', choices=[
        ('never', 'Never'),
        ('30', '30 days'),
        ('90', '90 days'),
        ('180', '180 days'),
        ('365', '365 days')
    ], default='90')
    
    submit = SubmitField('Generate API Key')
    
class ForgotPasswordForm(FlaskForm):
    """Formulaire de mot de passe oublié"""
    email = StringField('Email', validators=[
        DataRequired(message='Email is required'),
        Email(message='Please enter a valid email address')
    ])
    
    submit = SubmitField('Send Reset Instructions')

class ResetPasswordForm(FlaskForm):
    """Formulaire de réinitialisation de mot de passe"""
    password = PasswordField('New Password', validators=[
        DataRequired(message='Password is required'),
        Length(min=8, message='Password must be at least 8 characters long')
    ])
    
    confirm_password = PasswordField('Confirm Password', validators=[
        DataRequired(message='Please confirm your password'),
        EqualTo('password', message='Passwords must match')
    ])
    
    submit = SubmitField('Reset Password')
    
    def validate_password(self, field):
        """Validation du mot de passe"""
        password = field.data
        errors = []
        
        if not re.search(r'[A-Z]', password):
            errors.append('at least one uppercase letter')
        if not re.search(r'[a-z]', password):
            errors.append('at least one lowercase letter')
        if not re.search(r'\d', password):
            errors.append('at least one number')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            errors.append('at least one special character')
        
        if errors:
            raise ValidationError(f'Password must contain: {", ".join(errors)}')

class TwoFactorForm(FlaskForm):
    """Formulaire 2FA"""
    code = StringField('Verification Code', validators=[
        DataRequired(message='Verification code is required'),
        Length(min=6, max=6, message='Code must be 6 digits')
    ])
    
    remember_device = BooleanField('Remember this device for 30 days')
    
    submit = SubmitField('Verify')
    
    def validate_code(self, field):
        """Validate 6-digit code"""
        if not field.data.isdigit():
            raise ValidationError('Code must contain only digits')