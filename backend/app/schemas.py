from marshmallow import Schema, fields, validate, validates, ValidationError, pre_load, post_load
from datetime import datetime
import re

class UserSchema(Schema):
    id = fields.Int(dump_only=True)
    name = fields.Str(required=True, validate=validate.Length(min=2, max=100))
    email = fields.Email(required=True)
    company = fields.Str()
    role = fields.Str(dump_only=True)  # Should not be set via API
    profile_picture = fields.Str(dump_only=True)
    phone = fields.Str(validate=validate.Length(max=20))
    location = fields.Str(validate=validate.Length(max=100))
    timezone = fields.Str(default='UTC+00:00')
    is_active = fields.Bool(dump_only=True)
    email_verified = fields.Bool(dump_only=True)
    two_factor_enabled = fields.Bool(dump_only=True)
    email_notifications = fields.Bool(default=True)
    language = fields.Str(default='en', validate=validate.OneOf(['en', 'fr', 'es', 'ar']))
    date_format = fields.Str(default='MM/DD/YYYY', validate=validate.OneOf(['MM/DD/YYYY', 'DD/MM/YYYY', 'YYYY-MM-DD']))
    created_at = fields.DateTime(dump_only=True)
    updated_at = fields.DateTime(dump_only=True)
    last_login = fields.DateTime(dump_only=True)
    password_changed_at = fields.DateTime(dump_only=True)
    
    # Relationships
    cloud_accounts = fields.Nested('CloudAccountSchema', many=True, dump_only=True)
    sessions = fields.Nested('UserSessionSchema', many=True, dump_only=True)
    activities = fields.Nested('UserActivitySchema', many=True, dump_only=True)
    cloud_services = fields.Nested('CloudServiceSchema', many=True, dump_only=True)

class RegisterSchema(Schema):
    name = fields.Str(required=True, validate=validate.Length(min=2, max=100))
    email = fields.Email(required=True)
    password = fields.Str(required=True, validate=validate.Length(min=8))
    confirmPassword = fields.Str(required=True, validate=validate.Length(min=8))
    company = fields.Str(validate=validate.Length(max=150))
    cloud_type = fields.Str(required=True, validate=validate.OneOf(['private', 'public', 'hybrid', 'aws', 'azure', 'gcp']))
    
    @validates('password')
    def validate_password_strength(self, value):
        if not re.search(r'[A-Z]', value):
            raise ValidationError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', value):
            raise ValidationError('Password must contain at least one lowercase letter')
        if not re.search(r'[0-9]', value):
            raise ValidationError('Password must contain at least one number')
    
    @validates('confirmPassword')
    def validate_passwords_match(self, value):
        if 'password' in self.context and value != self.context.get('password'):
            raise ValidationError('Passwords do not match')
    
    @pre_load
    def validate_passwords(self, data, **kwargs):
        password = data.get('password')
        confirm_password = data.get('confirmPassword')
        
        if password and confirm_password and password != confirm_password:
            raise ValidationError('Passwords do not match')
        
        return data
    
    @post_load
    def remove_confirm_password(self, data, **kwargs):
        # Remove confirmPassword from data after validation
        data.pop('confirmPassword', None)
        return data

class LoginSchema(Schema):
    email = fields.Email(required=True)
    password = fields.Str(required=True, validate=validate.Length(min=1))
    remember_me = fields.Bool(default=False)

class UpdateProfileSchema(Schema):
    name = fields.Str(validate=validate.Length(min=2, max=100))
    phone = fields.Str(validate=validate.Length(max=20))
    location = fields.Str(validate=validate.Length(max=100))
    company = fields.Str(validate=validate.Length(max=150))
    timezone = fields.Str(validate=validate.Length(max=50))
    language = fields.Str(validate=validate.OneOf(['en', 'fr', 'es', 'ar']))
    date_format = fields.Str(validate=validate.OneOf(['MM/DD/YYYY', 'DD/MM/YYYY', 'YYYY-MM-DD']))
    email_notifications = fields.Bool()

class ChangePasswordSchema(Schema):
    current_password = fields.Str(required=True, validate=validate.Length(min=1))
    new_password = fields.Str(required=True, validate=validate.Length(min=8))
    confirm_password = fields.Str(required=True, validate=validate.Length(min=8))
    
    @validates('new_password')
    def validate_password_strength(self, value):
        if not re.search(r'[A-Z]', value):
            raise ValidationError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', value):
            raise ValidationError('Password must contain at least one lowercase letter')
        if not re.search(r'[0-9]', value):
            raise ValidationError('Password must contain at least one number')
    
    @pre_load
    def validate_passwords(self, data, **kwargs):
        new_password = data.get('new_password')
        confirm_password = data.get('confirm_password')
        
        if new_password and confirm_password and new_password != confirm_password:
            raise ValidationError('New passwords do not match')
        
        return data

class CloudAccountSchema(Schema):
    id = fields.Int(dump_only=True)
    user_id = fields.Int(dump_only=True)
    cloud_type = fields.Str(required=True, validate=validate.Length(max=20))
    created_at = fields.DateTime(dump_only=True)
    
    # Relationships
    user = fields.Nested(UserSchema, dump_only=True, exclude=('cloud_accounts', 'sessions', 'activities', 'cloud_services'))
    provider_configs = fields.Nested('CloudProviderConfigSchema', many=True, dump_only=True)
    resources = fields.Nested('ResourceSchema', many=True, dump_only=True)

class CloudProviderConfigSchema(Schema):
    id = fields.Int(dump_only=True)
    cloud_account_id = fields.Int(required=True)
    provider_type = fields.Str(required=True, validate=validate.OneOf(['aws', 'private', 'hybrid']))
    credentials = fields.Str()  # Will be encrypted
    config = fields.Str()  # JSON configuration
    is_active = fields.Bool(default=True)
    created_at = fields.DateTime(dump_only=True)
    updated_at = fields.DateTime(dump_only=True)
    
    # Relationships
    cloud_account = fields.Nested(CloudAccountSchema, dump_only=True, exclude=('provider_configs', 'resources'))
    resources = fields.Nested('ResourceSchema', many=True, dump_only=True)

class CloudConfigSchema(Schema):
    provider_type = fields.Str(required=True, validate=validate.OneOf(['aws', 'private', 'hybrid']))
    aws_access_key = fields.Str()
    aws_secret_key = fields.Str()
    aws_region = fields.Str(default='us-east-1')
    private_hostname = fields.Str()
    private_port = fields.Int(default=22, validate=validate.Range(min=1, max=65535))
    private_username = fields.Str()
    private_password = fields.Str()
    config = fields.Dict()
    
    @pre_load
    def prepare_data(self, data, **kwargs):
        # Convert form data to proper structure
        if 'config' not in data:
            data['config'] = {}
        
        # Handle AWS credentials
        if data.get('provider_type') == 'aws':
            if data.get('aws_access_key') and data.get('aws_secret_key'):
                data['credentials'] = {
                    'access_key': data['aws_access_key'],
                    'secret_key': data['aws_secret_key'],
                    'region': data.get('aws_region', 'us-east-1')
                }
        
        # Handle private cloud credentials
        elif data.get('provider_type') == 'private':
            if data.get('private_hostname') and data.get('private_username'):
                data['credentials'] = {
                    'hostname': data['private_hostname'],
                    'port': data.get('private_port', 22),
                    'username': data['private_username'],
                    'password': data.get('private_password')
                }
        
        return data
    
    @validates('provider_type')
    def validate_provider_fields(self, value, **kwargs):
        data = self.context.get('data', {})
        
        if value == 'aws':
            if not data.get('aws_access_key') or not data.get('aws_secret_key'):
                raise ValidationError('AWS access key and secret key are required')
        elif value == 'private':
            if not data.get('private_hostname'):
                raise ValidationError('Hostname is required for private cloud')
            if not data.get('private_username'):
                raise ValidationError('Username is required for private cloud')

class ResourceSchema(Schema):
    id = fields.Int(dump_only=True)
    cloud_account_id = fields.Int(dump_only=True)
    provider_config_id = fields.Int(dump_only=True)
    resource_id = fields.Str(required=True, validate=validate.Length(max=255))
    resource_type = fields.Str(required=True, validate=validate.Length(max=50))
    name = fields.Str(validate=validate.Length(max=255))
    status = fields.Str(validate=validate.Length(max=50))
    resource_metadata = fields.Str()  # JSON as string
    last_discovered = fields.DateTime(dump_only=True)
    created_at = fields.DateTime(dump_only=True)
    updated_at = fields.DateTime(dump_only=True)
    
    # Relationships
    cloud_account = fields.Nested(CloudAccountSchema, dump_only=True, exclude=('resources', 'provider_configs'))
    provider_config = fields.Nested(CloudProviderConfigSchema, dump_only=True, exclude=('resources',))

class UserSessionSchema(Schema):
    id = fields.Int(dump_only=True)
    user_id = fields.Int(dump_only=True)
    session_id = fields.Str(dump_only=True)
    ip_address = fields.Str(dump_only=True)
    user_agent = fields.Str(dump_only=True)
    device_type = fields.Str(dump_only=True)
    location = fields.Str(dump_only=True)
    is_active = fields.Bool(dump_only=True)
    created_at = fields.DateTime(dump_only=True)
    last_activity = fields.DateTime(dump_only=True)
    expires_at = fields.DateTime(dump_only=True)
    
    # Relationship
    user = fields.Nested(UserSchema, dump_only=True, only=('id', 'name', 'email'))

class UserActivitySchema(Schema):
    id = fields.Int(dump_only=True)
    user_id = fields.Int(dump_only=True)
    activity_type = fields.Str(dump_only=True)
    description = fields.Str(dump_only=True)
    ip_address = fields.Str(dump_only=True)
    user_agent = fields.Str(dump_only=True)
    metadata = fields.Str(dump_only=True)  # JSON as string
    created_at = fields.DateTime(dump_only=True)
    
    # Relationship
    user = fields.Nested(UserSchema, dump_only=True, only=('id', 'name', 'email'))

class CloudServiceSchema(Schema):
    id = fields.Int(dump_only=True)
    user_id = fields.Int(dump_only=True)
    service_type = fields.Str(required=True, validate=validate.OneOf(['aws', 'azure', 'gcp', 'digitalocean']))
    service_name = fields.Str(required=True, validate=validate.Length(min=1, max=100))
    credentials = fields.Str()  # Encrypted
    status = fields.Str(default='disconnected', validate=validate.OneOf(['connected', 'disconnected', 'error', 'pending']))
    last_sync = fields.DateTime(allow_none=True)
    settings = fields.Str()  # JSON as string
    created_at = fields.DateTime(dump_only=True)
    updated_at = fields.DateTime(dump_only=True)
    
    # Relationship
    user = fields.Nested(UserSchema, dump_only=True, only=('id', 'name', 'email'))

class ProfilePictureUploadSchema(Schema):
    profile_picture = fields.Raw(required=True)  # File field

class TwoFactorSchema(Schema):
    enabled = fields.Bool(required=True)
    code = fields.Str(validate=validate.Length(min=6, max=6))  # For verification

class EmailVerificationSchema(Schema):
    email = fields.Email(required=True)

class PasswordResetRequestSchema(Schema):
    email = fields.Email(required=True)

class PasswordResetConfirmSchema(Schema):
    token = fields.Str(required=True)
    new_password = fields.Str(required=True, validate=validate.Length(min=8))
    confirm_password = fields.Str(required=True, validate=validate.Length(min=8))
    
    @validates('new_password')
    def validate_password_strength(self, value):
        if not re.search(r'[A-Z]', value):
            raise ValidationError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', value):
            raise ValidationError('Password must contain at least one lowercase letter')
        if not re.search(r'[0-9]', value):
            raise ValidationError('Password must contain at least one number')
    
    @pre_load
    def validate_passwords(self, data, **kwargs):
        new_password = data.get('new_password')
        confirm_password = data.get('confirm_password')
        
        if new_password and confirm_password and new_password != confirm_password:
            raise ValidationError('Passwords do not match')
        
        return data

# Utility schemas for API responses
class SuccessResponseSchema(Schema):
    success = fields.Bool(required=True)
    message = fields.Str()
    data = fields.Dict()

class ErrorResponseSchema(Schema):
    success = fields.Bool(required=True)
    error = fields.Str(required=True)
    message = fields.Str()
    details = fields.Dict()

class PaginationSchema(Schema):
    page = fields.Int(default=1, validate=validate.Range(min=1))
    per_page = fields.Int(default=20, validate=validate.Range(min=1, max=100))
    total = fields.Int(dump_only=True)
    pages = fields.Int(dump_only=True)
    has_next = fields.Bool(dump_only=True)
    has_prev = fields.Bool(dump_only=True)

# Helper functions for validation
def validate_email_not_exists(email):
    """Custom validator to check if email doesn't exist"""
    from app.models import User
    user = User.query.filter_by(email=email).first()
    if user:
        raise ValidationError('Email already registered')

def validate_phone_number(phone):
    """Validate phone number format"""
    if phone and not re.match(r'^\+?[\d\s\-\(\)]{10,}$', phone):
        raise ValidationError('Invalid phone number format')