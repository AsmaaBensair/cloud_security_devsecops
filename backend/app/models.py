from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
from .database import db
import json
from user_agents import parse
from sqlalchemy.orm import foreign
from sqlalchemy import and_

# =========================================================
# 👤 USER MODEL
# =========================================================

class User(db.Model, UserMixin):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.Text, nullable=False)
    company = db.Column(db.String(150))
    role = db.Column(db.String(50), default='admin')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    profile_picture = db.Column(db.String(255), nullable=True)
    phone = db.Column(db.String(20), nullable=True)
    location = db.Column(db.String(100), nullable=True)
    timezone = db.Column(db.String(50), nullable=True, default='UTC+00:00')
    
    # Security fields
    is_active = db.Column(db.Boolean, default=True)
    email_verified = db.Column(db.Boolean, default=False)
    two_factor_enabled = db.Column(db.Boolean, default=False)
    two_factor_secret = db.Column(db.String(32), nullable=True)
    email_notifications = db.Column(db.Boolean, default=True)
    language = db.Column(db.String(10), default='en')
    date_format = db.Column(db.String(20), default='MM/DD/YYYY')
    last_login = db.Column(db.DateTime, nullable=True)
    password_changed_at = db.Column(db.DateTime, default=datetime.utcnow)
    provider = db.Column(db.String(20), nullable=True)  # aws, azure, gcp
    
    # Relationships
    aws_config = db.relationship('AWSConfig', back_populates='user', uselist=False, cascade='all, delete-orphan')
    azure_config = db.relationship('AzureConfig', back_populates='user', uselist=False, cascade='all, delete-orphan')
    gcp_config = db.relationship('GCPConfig', back_populates='user', uselist=False, cascade='all, delete-orphan')
    
    sessions = db.relationship('UserSession', back_populates='user', lazy=True, cascade='all, delete-orphan')
    activities = db.relationship('UserActivity', back_populates='user', lazy=True, cascade='all, delete-orphan')
    alerts = db.relationship('Alert', back_populates='user', lazy=True, cascade='all, delete-orphan')
    costs = db.relationship('CostRecord', back_populates='user', lazy=True, cascade='all, delete-orphan')
    activity_logs = db.relationship('ActivityLog', back_populates='user', lazy=True, cascade='all, delete-orphan')
    security_scans = db.relationship('SecurityScan', back_populates='user', lazy=True, cascade='all, delete-orphan')
    compliance_checks = db.relationship('ComplianceCheck', back_populates='user', lazy=True, cascade='all, delete-orphan')
    resources = db.relationship('Resource', back_populates='user', lazy=True, cascade='all, delete-orphan')
    patch_history = db.relationship('PatchHistory', back_populates='user', lazy=True, cascade='all, delete-orphan')
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
        self.password_changed_at = datetime.utcnow()
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
    
    def get_profile_picture_url(self):
        if self.profile_picture:
            return f'/static/uploads/profile_pictures/{self.profile_picture}'
        return '/static/img/default-avatar.png'
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'email': self.email,
            'company': self.company,
            'role': self.role,
            'profile_picture': self.profile_picture,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'last_login': self.last_login.isoformat() if self.last_login else None,
            'email_verified': self.email_verified,
            'two_factor_enabled': self.two_factor_enabled,
            'is_active': self.is_active,
            'provider': self.provider
        }
    
    def is_cloud_configured(self):
        """Check if the user's cloud provider is configured"""
        if self.provider == 'aws' and self.aws_config:
            return self.aws_config.is_configured
        elif self.provider == 'azure' and self.azure_config:
            return self.azure_config.is_configured
        elif self.provider == 'gcp' and self.gcp_config:
            return self.gcp_config.is_configured
        return False
    
    def __repr__(self):
        return f'<User {self.email}>'


# =========================================================
# ☁️ AWS CONFIG
# =========================================================

class AWSConfig(db.Model):
    __tablename__ = 'aws_configs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, unique=True)
    
    # Account info
    account_name = db.Column(db.String(100), nullable=False, default='AWS Account')
    account_id = db.Column(db.String(20), nullable=True)
    
    # Credentials
    access_key = db.Column(db.String(100), nullable=True)
    secret_key = db.Column(db.String(100), nullable=True)
    default_region = db.Column(db.String(50), default='us-east-1')
    
    # IAM Role
    role_arn = db.Column(db.String(255), nullable=True)
    external_id = db.Column(db.String(100), nullable=True)
    
    # Scan configuration
    scan_all_regions = db.Column(db.Boolean, default=True)
    selected_regions = db.Column(db.JSON, default=lambda: ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1'])
    
    # Status
    connection_status = db.Column(db.String(20), default='pending')
    is_configured = db.Column(db.Boolean, default=False)
    is_active = db.Column(db.Boolean, default=True)
    
    # Scan tracking
    last_scan_at = db.Column(db.DateTime, nullable=True)
    last_scan_status = db.Column(db.String(20), default='never')
    
    # Timestamps
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    user = db.relationship('User', back_populates='aws_config')
    
    resources = db.relationship(
        'Resource',
        back_populates='aws_config_ref',
        lazy=True,
        cascade='all, delete-orphan',
        primaryjoin=lambda: and_(
            Resource.provider == 'aws',
            foreign(Resource.provider_config_id) == AWSConfig.id
        ),
        viewonly=True
    )
    
    # Class constants for available regions
    AVAILABLE_REGIONS = [
        {'value': 'us-east-1', 'label': 'US East (N. Virginia)', 'opt': True},
        {'value': 'us-east-2', 'label': 'US East (Ohio)', 'opt': True},
        {'value': 'us-west-1', 'label': 'US West (N. California)', 'opt': True},
        {'value': 'us-west-2', 'label': 'US West (Oregon)', 'opt': True},
        {'value': 'af-south-1', 'label': 'Africa (Cape Town)', 'opt': True},
        {'value': 'ap-east-1', 'label': 'Asia Pacific (Hong Kong)', 'opt': True},
        {'value': 'ap-south-1', 'label': 'Asia Pacific (Mumbai)', 'opt': True},
        {'value': 'ap-northeast-1', 'label': 'Asia Pacific (Tokyo)', 'opt': True},
        {'value': 'ap-northeast-2', 'label': 'Asia Pacific (Seoul)', 'opt': True},
        {'value': 'ap-northeast-3', 'label': 'Asia Pacific (Osaka)', 'opt': True},
        {'value': 'ap-southeast-1', 'label': 'Asia Pacific (Singapore)', 'opt': True},
        {'value': 'ap-southeast-2', 'label': 'Asia Pacific (Sydney)', 'opt': True},
        {'value': 'ap-southeast-3', 'label': 'Asia Pacific (Jakarta)', 'opt': True},
        {'value': 'ca-central-1', 'label': 'Canada (Central)', 'opt': True},
        {'value': 'eu-central-1', 'label': 'Europe (Frankfurt)', 'opt': True},
        {'value': 'eu-west-1', 'label': 'Europe (Ireland)', 'opt': True},
        {'value': 'eu-west-2', 'label': 'Europe (London)', 'opt': True},
        {'value': 'eu-west-3', 'label': 'Europe (Paris)', 'opt': True},
        {'value': 'eu-south-1', 'label': 'Europe (Milan)', 'opt': True},
        {'value': 'eu-north-1', 'label': 'Europe (Stockholm)', 'opt': True},
        {'value': 'me-south-1', 'label': 'Middle East (Bahrain)', 'opt': True},
        {'value': 'me-central-1', 'label': 'Middle East (UAE)', 'opt': True},
        {'value': 'sa-east-1', 'label': 'South America (São Paulo)', 'opt': True}
    ]
    
    DEFAULT_REGIONS = ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1']
    
    def get_regions_to_scan(self):
        if self.scan_all_regions:
            return [r['value'] for r in self.AVAILABLE_REGIONS]
        return self.selected_regions or self.DEFAULT_REGIONS
    
    def __repr__(self):
        return f'<AWSConfig for User {self.user_id}>'


# =========================================================
# ☁️ AZURE CONFIG
# =========================================================

class AzureConfig(db.Model):
    __tablename__ = 'azure_configs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, unique=True)
    
    # Account info
    account_name = db.Column(db.String(100), nullable=False, default='Azure Account')
    
    # Credentials
    subscription_id = db.Column(db.String(100), nullable=True)
    tenant_id = db.Column(db.String(100), nullable=True)
    client_id = db.Column(db.String(100), nullable=True)
    client_secret = db.Column(db.String(100), nullable=True)
    
    # Scan configuration
    scan_all_locations = db.Column(db.Boolean, default=True)
    selected_locations = db.Column(db.JSON, default=lambda: ['eastus', 'westeurope', 'southeastasia'])
    
    # Status
    connection_status = db.Column(db.String(20), default='pending')
    is_configured = db.Column(db.Boolean, default=False)
    is_active = db.Column(db.Boolean, default=True)
    
    # Scan tracking
    last_scan_at = db.Column(db.DateTime, nullable=True)
    last_scan_status = db.Column(db.String(20), default='never')
    
    # Timestamps
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    user = db.relationship('User', back_populates='azure_config')
    
    resources = db.relationship(
        'Resource',
        back_populates='azure_config_ref',
        lazy=True,
        cascade='all, delete-orphan',
        primaryjoin=lambda: and_(
            Resource.provider == 'azure',
            foreign(Resource.provider_config_id) == AzureConfig.id
        ),
        viewonly=True
    )
    
    # Class constants for available locations
    AVAILABLE_LOCATIONS = [
        {'value': 'eastus', 'label': 'East US', 'opt': True},
        {'value': 'eastus2', 'label': 'East US 2', 'opt': True},
        {'value': 'westus', 'label': 'West US', 'opt': True},
        {'value': 'westus2', 'label': 'West US 2', 'opt': True},
        {'value': 'westus3', 'label': 'West US 3', 'opt': True},
        {'value': 'centralus', 'label': 'Central US', 'opt': True},
        {'value': 'northcentralus', 'label': 'North Central US', 'opt': True},
        {'value': 'southcentralus', 'label': 'South Central US', 'opt': True},
        {'value': 'westeurope', 'label': 'West Europe', 'opt': True},
        {'value': 'northeurope', 'label': 'North Europe', 'opt': True},
        {'value': 'uksouth', 'label': 'UK South', 'opt': True},
        {'value': 'ukwest', 'label': 'UK West', 'opt': True},
        {'value': 'southeastasia', 'label': 'Southeast Asia', 'opt': True},
        {'value': 'eastasia', 'label': 'East Asia', 'opt': True},
        {'value': 'japaneast', 'label': 'Japan East', 'opt': True},
        {'value': 'japanwest', 'label': 'Japan West', 'opt': True},
        {'value': 'australiaeast', 'label': 'Australia East', 'opt': True},
        {'value': 'australiasoutheast', 'label': 'Australia Southeast', 'opt': True},
        {'value': 'australiacentral', 'label': 'Australia Central', 'opt': True},
        {'value': 'brazilsouth', 'label': 'Brazil South', 'opt': True},
        {'value': 'brazilsoutheast', 'label': 'Brazil Southeast', 'opt': True},
        {'value': 'canadacentral', 'label': 'Canada Central', 'opt': True},
        {'value': 'canadaeast', 'label': 'Canada East', 'opt': True},
        {'value': 'centralindia', 'label': 'Central India', 'opt': True},
        {'value': 'southindia', 'label': 'South India', 'opt': True},
        {'value': 'westindia', 'label': 'West India', 'opt': True},
        {'value': 'koreacentral', 'label': 'Korea Central', 'opt': True},
        {'value': 'koreasouth', 'label': 'Korea South', 'opt': True},
        {'value': 'francecentral', 'label': 'France Central', 'opt': True},
        {'value': 'francesouth', 'label': 'France South', 'opt': True},
        {'value': 'switzerlandnorth', 'label': 'Switzerland North', 'opt': True},
        {'value': 'switzerlandwest', 'label': 'Switzerland West', 'opt': True},
        {'value': 'germanywestcentral', 'label': 'Germany West Central', 'opt': True},
        {'value': 'germanynorth', 'label': 'Germany North', 'opt': True},
        {'value': 'norwayeast', 'label': 'Norway East', 'opt': True},
        {'value': 'norwaywest', 'label': 'Norway West', 'opt': True},
        {'value': 'southafricanorth', 'label': 'South Africa North', 'opt': True},
        {'value': 'southafricawest', 'label': 'South Africa West', 'opt': True},
        {'value': 'uaenorth', 'label': 'UAE North', 'opt': True},
        {'value': 'uaecentral', 'label': 'UAE Central', 'opt': True}
    ]
    
    DEFAULT_LOCATIONS = ['eastus', 'westeurope', 'southeastasia']
    
    def get_locations_to_scan(self):
        if self.scan_all_locations:
            return [l['value'] for l in self.AVAILABLE_LOCATIONS]
        return self.selected_locations or self.DEFAULT_LOCATIONS
    
    def __repr__(self):
        return f'<AzureConfig for User {self.user_id}>'


# =========================================================
# ☁️ GCP CONFIG
# =========================================================

class GCPConfig(db.Model):
    __tablename__ = 'gcp_configs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, unique=True)
    
    # Account info
    account_name = db.Column(db.String(100), nullable=False, default='GCP Account')
    project_id = db.Column(db.String(100), nullable=True)
    
    # Credentials
    service_account_json = db.Column(db.Text, nullable=True)
    
    # Scan configuration
    scan_all_zones = db.Column(db.Boolean, default=True)
    selected_zones = db.Column(db.JSON, default=lambda: ['us-central1-a', 'europe-west1-b', 'asia-east1-a'])
    
    # Status
    connection_status = db.Column(db.String(20), default='pending')
    is_configured = db.Column(db.Boolean, default=False)
    is_active = db.Column(db.Boolean, default=True)
    
    # Scan tracking
    last_scan_at = db.Column(db.DateTime, nullable=True)
    last_scan_status = db.Column(db.String(20), default='never')
    
    # Timestamps
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    user = db.relationship('User', back_populates='gcp_config')
    
    resources = db.relationship(
        'Resource',
        back_populates='gcp_config_ref',
        lazy=True,
        cascade='all, delete-orphan',
        primaryjoin=lambda: and_(
            Resource.provider == 'gcp',
            foreign(Resource.provider_config_id) == GCPConfig.id
        ),
        viewonly=True
    )
    
    # Class constants for available zones by region
    AVAILABLE_ZONES = [
        # Americas
        {'value': 'us-central1-a', 'label': 'us-central1 (Iowa) - Zone A', 'region': 'us-central1', 'opt': True},
        {'value': 'us-central1-b', 'label': 'us-central1 (Iowa) - Zone B', 'region': 'us-central1', 'opt': True},
        {'value': 'us-central1-c', 'label': 'us-central1 (Iowa) - Zone C', 'region': 'us-central1', 'opt': True},
        {'value': 'us-central1-f', 'label': 'us-central1 (Iowa) - Zone F', 'region': 'us-central1', 'opt': True},
        {'value': 'us-east1-b', 'label': 'us-east1 (South Carolina) - Zone B', 'region': 'us-east1', 'opt': True},
        {'value': 'us-east1-c', 'label': 'us-east1 (South Carolina) - Zone C', 'region': 'us-east1', 'opt': True},
        {'value': 'us-east1-d', 'label': 'us-east1 (South Carolina) - Zone D', 'region': 'us-east1', 'opt': True},
        {'value': 'us-east4-a', 'label': 'us-east4 (Northern Virginia) - Zone A', 'region': 'us-east4', 'opt': True},
        {'value': 'us-east4-b', 'label': 'us-east4 (Northern Virginia) - Zone B', 'region': 'us-east4', 'opt': True},
        {'value': 'us-east4-c', 'label': 'us-east4 (Northern Virginia) - Zone C', 'region': 'us-east4', 'opt': True},
        {'value': 'us-west1-a', 'label': 'us-west1 (Oregon) - Zone A', 'region': 'us-west1', 'opt': True},
        {'value': 'us-west1-b', 'label': 'us-west1 (Oregon) - Zone B', 'region': 'us-west1', 'opt': True},
        {'value': 'us-west1-c', 'label': 'us-west1 (Oregon) - Zone C', 'region': 'us-west1', 'opt': True},
        {'value': 'us-west2-a', 'label': 'us-west2 (Los Angeles) - Zone A', 'region': 'us-west2', 'opt': True},
        {'value': 'us-west2-b', 'label': 'us-west2 (Los Angeles) - Zone B', 'region': 'us-west2', 'opt': True},
        {'value': 'us-west2-c', 'label': 'us-west2 (Los Angeles) - Zone C', 'region': 'us-west2', 'opt': True},
        {'value': 'us-west3-a', 'label': 'us-west3 (Salt Lake City) - Zone A', 'region': 'us-west3', 'opt': True},
        {'value': 'us-west3-b', 'label': 'us-west3 (Salt Lake City) - Zone B', 'region': 'us-west3', 'opt': True},
        {'value': 'us-west3-c', 'label': 'us-west3 (Salt Lake City) - Zone C', 'region': 'us-west3', 'opt': True},
        {'value': 'us-west4-a', 'label': 'us-west4 (Las Vegas) - Zone A', 'region': 'us-west4', 'opt': True},
        {'value': 'us-west4-b', 'label': 'us-west4 (Las Vegas) - Zone B', 'region': 'us-west4', 'opt': True},
        {'value': 'us-west4-c', 'label': 'us-west4 (Las Vegas) - Zone C', 'region': 'us-west4', 'opt': True},
        {'value': 'northamerica-northeast1-a', 'label': 'northamerica-northeast1 (Montreal) - Zone A', 'region': 'northamerica-northeast1', 'opt': True},
        {'value': 'northamerica-northeast1-b', 'label': 'northamerica-northeast1 (Montreal) - Zone B', 'region': 'northamerica-northeast1', 'opt': True},
        {'value': 'northamerica-northeast1-c', 'label': 'northamerica-northeast1 (Montreal) - Zone C', 'region': 'northamerica-northeast1', 'opt': True},
        {'value': 'southamerica-east1-a', 'label': 'southamerica-east1 (São Paulo) - Zone A', 'region': 'southamerica-east1', 'opt': True},
        {'value': 'southamerica-east1-b', 'label': 'southamerica-east1 (São Paulo) - Zone B', 'region': 'southamerica-east1', 'opt': True},
        {'value': 'southamerica-east1-c', 'label': 'southamerica-east1 (São Paulo) - Zone C', 'region': 'southamerica-east1', 'opt': True},
        
        # Europe
        {'value': 'europe-west1-b', 'label': 'europe-west1 (Belgium) - Zone B', 'region': 'europe-west1', 'opt': True},
        {'value': 'europe-west1-c', 'label': 'europe-west1 (Belgium) - Zone C', 'region': 'europe-west1', 'opt': True},
        {'value': 'europe-west1-d', 'label': 'europe-west1 (Belgium) - Zone D', 'region': 'europe-west1', 'opt': True},
        {'value': 'europe-west2-a', 'label': 'europe-west2 (London) - Zone A', 'region': 'europe-west2', 'opt': True},
        {'value': 'europe-west2-b', 'label': 'europe-west2 (London) - Zone B', 'region': 'europe-west2', 'opt': True},
        {'value': 'europe-west2-c', 'label': 'europe-west2 (London) - Zone C', 'region': 'europe-west2', 'opt': True},
        {'value': 'europe-west3-a', 'label': 'europe-west3 (Frankfurt) - Zone A', 'region': 'europe-west3', 'opt': True},
        {'value': 'europe-west3-b', 'label': 'europe-west3 (Frankfurt) - Zone B', 'region': 'europe-west3', 'opt': True},
        {'value': 'europe-west3-c', 'label': 'europe-west3 (Frankfurt) - Zone C', 'region': 'europe-west3', 'opt': True},
        {'value': 'europe-west4-a', 'label': 'europe-west4 (Netherlands) - Zone A', 'region': 'europe-west4', 'opt': True},
        {'value': 'europe-west4-b', 'label': 'europe-west4 (Netherlands) - Zone B', 'region': 'europe-west4', 'opt': True},
        {'value': 'europe-west4-c', 'label': 'europe-west4 (Netherlands) - Zone C', 'region': 'europe-west4', 'opt': True},
        {'value': 'europe-west6-a', 'label': 'europe-west6 (Zurich) - Zone A', 'region': 'europe-west6', 'opt': True},
        {'value': 'europe-west6-b', 'label': 'europe-west6 (Zurich) - Zone B', 'region': 'europe-west6', 'opt': True},
        {'value': 'europe-west6-c', 'label': 'europe-west6 (Zurich) - Zone C', 'region': 'europe-west6', 'opt': True},
        {'value': 'europe-north1-a', 'label': 'europe-north1 (Finland) - Zone A', 'region': 'europe-north1', 'opt': True},
        {'value': 'europe-north1-b', 'label': 'europe-north1 (Finland) - Zone B', 'region': 'europe-north1', 'opt': True},
        {'value': 'europe-north1-c', 'label': 'europe-north1 (Finland) - Zone C', 'region': 'europe-north1', 'opt': True},
        {'value': 'europe-central2-a', 'label': 'europe-central2 (Warsaw) - Zone A', 'region': 'europe-central2', 'opt': True},
        {'value': 'europe-central2-b', 'label': 'europe-central2 (Warsaw) - Zone B', 'region': 'europe-central2', 'opt': True},
        {'value': 'europe-central2-c', 'label': 'europe-central2 (Warsaw) - Zone C', 'region': 'europe-central2', 'opt': True},
        
        # Asia-Pacific
        {'value': 'asia-east1-a', 'label': 'asia-east1 (Taiwan) - Zone A', 'region': 'asia-east1', 'opt': True},
        {'value': 'asia-east1-b', 'label': 'asia-east1 (Taiwan) - Zone B', 'region': 'asia-east1', 'opt': True},
        {'value': 'asia-east1-c', 'label': 'asia-east1 (Taiwan) - Zone C', 'region': 'asia-east1', 'opt': True},
        {'value': 'asia-east2-a', 'label': 'asia-east2 (Hong Kong) - Zone A', 'region': 'asia-east2', 'opt': True},
        {'value': 'asia-east2-b', 'label': 'asia-east2 (Hong Kong) - Zone B', 'region': 'asia-east2', 'opt': True},
        {'value': 'asia-east2-c', 'label': 'asia-east2 (Hong Kong) - Zone C', 'region': 'asia-east2', 'opt': True},
        {'value': 'asia-northeast1-a', 'label': 'asia-northeast1 (Tokyo) - Zone A', 'region': 'asia-northeast1', 'opt': True},
        {'value': 'asia-northeast1-b', 'label': 'asia-northeast1 (Tokyo) - Zone B', 'region': 'asia-northeast1', 'opt': True},
        {'value': 'asia-northeast1-c', 'label': 'asia-northeast1 (Tokyo) - Zone C', 'region': 'asia-northeast1', 'opt': True},
        {'value': 'asia-northeast2-a', 'label': 'asia-northeast2 (Osaka) - Zone A', 'region': 'asia-northeast2', 'opt': True},
        {'value': 'asia-northeast2-b', 'label': 'asia-northeast2 (Osaka) - Zone B', 'region': 'asia-northeast2', 'opt': True},
        {'value': 'asia-northeast2-c', 'label': 'asia-northeast2 (Osaka) - Zone C', 'region': 'asia-northeast2', 'opt': True},
        {'value': 'asia-northeast3-a', 'label': 'asia-northeast3 (Seoul) - Zone A', 'region': 'asia-northeast3', 'opt': True},
        {'value': 'asia-northeast3-b', 'label': 'asia-northeast3 (Seoul) - Zone B', 'region': 'asia-northeast3', 'opt': True},
        {'value': 'asia-northeast3-c', 'label': 'asia-northeast3 (Seoul) - Zone C', 'region': 'asia-northeast3', 'opt': True},
        {'value': 'asia-south1-a', 'label': 'asia-south1 (Mumbai) - Zone A', 'region': 'asia-south1', 'opt': True},
        {'value': 'asia-south1-b', 'label': 'asia-south1 (Mumbai) - Zone B', 'region': 'asia-south1', 'opt': True},
        {'value': 'asia-south1-c', 'label': 'asia-south1 (Mumbai) - Zone C', 'region': 'asia-south1', 'opt': True},
        {'value': 'asia-south2-a', 'label': 'asia-south2 (Delhi) - Zone A', 'region': 'asia-south2', 'opt': True},
        {'value': 'asia-south2-b', 'label': 'asia-south2 (Delhi) - Zone B', 'region': 'asia-south2', 'opt': True},
        {'value': 'asia-south2-c', 'label': 'asia-south2 (Delhi) - Zone C', 'region': 'asia-south2', 'opt': True},
        {'value': 'asia-southeast1-a', 'label': 'asia-southeast1 (Singapore) - Zone A', 'region': 'asia-southeast1', 'opt': True},
        {'value': 'asia-southeast1-b', 'label': 'asia-southeast1 (Singapore) - Zone B', 'region': 'asia-southeast1', 'opt': True},
        {'value': 'asia-southeast1-c', 'label': 'asia-southeast1 (Singapore) - Zone C', 'region': 'asia-southeast1', 'opt': True},
        {'value': 'asia-southeast2-a', 'label': 'asia-southeast2 (Jakarta) - Zone A', 'region': 'asia-southeast2', 'opt': True},
        {'value': 'asia-southeast2-b', 'label': 'asia-southeast2 (Jakarta) - Zone B', 'region': 'asia-southeast2', 'opt': True},
        {'value': 'asia-southeast2-c', 'label': 'asia-southeast2 (Jakarta) - Zone C', 'region': 'asia-southeast2', 'opt': True},
        
        # Australia
        {'value': 'australia-southeast1-a', 'label': 'australia-southeast1 (Sydney) - Zone A', 'region': 'australia-southeast1', 'opt': True},
        {'value': 'australia-southeast1-b', 'label': 'australia-southeast1 (Sydney) - Zone B', 'region': 'australia-southeast1', 'opt': True},
        {'value': 'australia-southeast1-c', 'label': 'australia-southeast1 (Sydney) - Zone C', 'region': 'australia-southeast1', 'opt': True},
        {'value': 'australia-southeast2-a', 'label': 'australia-southeast2 (Melbourne) - Zone A', 'region': 'australia-southeast2', 'opt': True},
        {'value': 'australia-southeast2-b', 'label': 'australia-southeast2 (Melbourne) - Zone B', 'region': 'australia-southeast2', 'opt': True},
        {'value': 'australia-southeast2-c', 'label': 'australia-southeast2 (Melbourne) - Zone C', 'region': 'australia-southeast2', 'opt': True},
        
        # Middle East
        {'value': 'me-west1-a', 'label': 'me-west1 (Tel Aviv) - Zone A', 'region': 'me-west1', 'opt': True},
        {'value': 'me-west1-b', 'label': 'me-west1 (Tel Aviv) - Zone B', 'region': 'me-west1', 'opt': True},
        {'value': 'me-west1-c', 'label': 'me-west1 (Tel Aviv) - Zone C', 'region': 'me-west1', 'opt': True},
        {'value': 'me-central1-a', 'label': 'me-central1 (Doha) - Zone A', 'region': 'me-central1', 'opt': True},
        {'value': 'me-central1-b', 'label': 'me-central1 (Doha) - Zone B', 'region': 'me-central1', 'opt': True},
        {'value': 'me-central1-c', 'label': 'me-central1 (Doha) - Zone C', 'region': 'me-central1', 'opt': True},
        {'value': 'me-central2-a', 'label': 'me-central2 (Dammam) - Zone A', 'region': 'me-central2', 'opt': True},
        {'value': 'me-central2-b', 'label': 'me-central2 (Dammam) - Zone B', 'region': 'me-central2', 'opt': True},
        {'value': 'me-central2-c', 'label': 'me-central2 (Dammam) - Zone C', 'region': 'me-central2', 'opt': True},
        
        # Africa
        {'value': 'africa-south1-a', 'label': 'africa-south1 (Johannesburg) - Zone A', 'region': 'africa-south1', 'opt': True},
        {'value': 'africa-south1-b', 'label': 'africa-south1 (Johannesburg) - Zone B', 'region': 'africa-south1', 'opt': True},
        {'value': 'africa-south1-c', 'label': 'africa-south1 (Johannesburg) - Zone C', 'region': 'africa-south1', 'opt': True}
    ]
    
    DEFAULT_ZONES = ['us-central1-a', 'europe-west1-b', 'asia-east1-a']
    
    def get_zones_to_scan(self):
        if self.scan_all_zones:
            return [z['value'] for z in self.AVAILABLE_ZONES]
        return self.selected_zones or self.DEFAULT_ZONES
    
    def get_zones_by_region(self, region):
        return [z for z in self.AVAILABLE_ZONES if z['region'] == region]
    
    def __repr__(self):
        return f'<GCPConfig for User {self.user_id}>'


# =========================================================
# 🖥️ CLOUD RESOURCES
# =========================================================

class Resource(db.Model):
    __tablename__ = "resources"

    id = db.Column(db.Integer, primary_key=True)

    # User relation
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Provider info
    provider = db.Column(db.String(20), nullable=False)
    provider_config_id = db.Column(db.Integer, nullable=True, index=True)

    # Native resource ID from provider
    resource_id = db.Column(db.String(512), nullable=False)

    # Resource metadata
    resource_type = db.Column(db.String(100), nullable=False)
    name = db.Column(db.String(255), nullable=False)
    region = db.Column(db.String(100), nullable=True)
    zone = db.Column(db.String(100), nullable=True)
    status = db.Column(db.String(50), default="running")
    public_exposed = db.Column(db.Boolean, default=False)
    
    # Tags and metadata
    tags = db.Column(db.JSON, nullable=True)
    resource_metadata = db.Column(db.JSON, nullable=True)

    # Scan tracking
    last_discovered = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Constraints
    __table_args__ = (
        db.UniqueConstraint(
            "user_id",
            "provider",
            "resource_id",
            name="uq_user_provider_resource"
        ),
        db.Index(
            "idx_resource_user_provider",
            "user_id",
            "provider"
        ),
    )

    # Relationships
    user = db.relationship('User', back_populates='resources')
    
    aws_config_ref = db.relationship(
        'AWSConfig',
        back_populates='resources',
        primaryjoin=lambda: and_(
            Resource.provider == 'aws',
            foreign(Resource.provider_config_id) == AWSConfig.id
        ),
        viewonly=True
    )
    
    azure_config_ref = db.relationship(
        'AzureConfig',
        back_populates='resources',
        primaryjoin=lambda: and_(
            Resource.provider == 'azure',
            foreign(Resource.provider_config_id) == AzureConfig.id
        ),
        viewonly=True
    )
    
    gcp_config_ref = db.relationship(
        'GCPConfig',
        back_populates='resources',
        primaryjoin=lambda: and_(
            Resource.provider == 'gcp',
            foreign(Resource.provider_config_id) == GCPConfig.id
        ),
        viewonly=True
    )
    
    vulnerabilities = db.relationship(
        'Vulnerability',
        back_populates='resource',
        lazy=True,
        cascade='all, delete-orphan'
    )
    
    metrics = db.relationship(
        'ResourceMetric',
        back_populates='resource',
        lazy=True,
        cascade='all, delete-orphan'
    )
    
    patch_history = db.relationship(
        'PatchHistory',
        back_populates='resource',
        lazy=True,
        cascade='all, delete-orphan'
    )
    
    compliance_checks = db.relationship(
        'ComplianceCheck',
        back_populates='resource',
        lazy=True,
        cascade='all, delete-orphan'
    )

    def __repr__(self):
        return f"<Resource {self.name} ({self.resource_type})>"


# =========================================================
# 🚨 VULNERABILITIES
# =========================================================

class Vulnerability(db.Model):
    __tablename__ = 'vulnerabilities'
    
    id = db.Column(db.Integer, primary_key=True)
    resource_id = db.Column(db.Integer, db.ForeignKey('resources.id'), nullable=False)
    
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=True)
    fix_action = db.Column(db.String(100), nullable=True)
    
    severity = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(20), default='open')
  # CVE identifier if applicable
    
    detected_at = db.Column(db.DateTime, default=datetime.utcnow)
    resolved_at = db.Column(db.DateTime, nullable=True)
    
    # Relationships
    resource = db.relationship(
        'Resource',
        back_populates='vulnerabilities'
    )
    
    patch_history = db.relationship(
        'PatchHistory',
        back_populates='vulnerability',
        lazy=True,
        cascade='all, delete-orphan'
    )
    
    def __repr__(self):
        return f'<Vulnerability {self.id}: {self.severity} - {self.title[:50]}>'


# =========================================================
# 📊 RESOURCE METRICS
# =========================================================

class ResourceMetric(db.Model):
    __tablename__ = 'resource_metrics'
    
    id = db.Column(db.Integer, primary_key=True)
    resource_id = db.Column(db.Integer, db.ForeignKey('resources.id', ondelete='CASCADE'), nullable=False)
    metric_type = db.Column(db.String(50), nullable=False)
    value = db.Column(db.Float, nullable=False)
    unit = db.Column(db.String(20), default='%')
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    
    resource = db.relationship(
        'Resource',
        back_populates='metrics'
    )
    
    def __repr__(self):
        return f'<ResourceMetric {self.metric_type}: {self.value}{self.unit}>'


# =========================================================
# 📋 PATCH HISTORY
# =========================================================

class PatchHistory(db.Model):
    __tablename__ = 'patch_history'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    resource_id = db.Column(db.Integer, db.ForeignKey('resources.id'), nullable=False)
    vulnerability_id = db.Column(db.Integer, db.ForeignKey('vulnerabilities.id'), nullable=True)
    
    patch_type = db.Column(db.String(50), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='pending')
    details = db.Column(db.Text, nullable=True)
    
    applied_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    user = db.relationship(
        'User',
        back_populates='patch_history'
    )
    
    resource = db.relationship(
        'Resource',
        back_populates='patch_history'
    )
    
    vulnerability = db.relationship(
        'Vulnerability',
        back_populates='patch_history'
    )
    
    def __repr__(self):
        return f'<PatchHistory {self.id}: {self.patch_type} - {self.status}>'


# =========================================================
# 🔐 USER SESSION MANAGEMENT
# =========================================================

class UserSession(db.Model):
    __tablename__ = 'user_sessions'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    session_id = db.Column(db.String(128), unique=True, nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.Text, nullable=True)
    device_type = db.Column(db.String(50), nullable=True)
    location = db.Column(db.Text, nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_activity = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=True)
    
    user = db.relationship(
        'User',
        back_populates='sessions'
    )
    
    def __repr__(self):
        return f'<UserSession {self.session_id[:8]}... for User {self.user_id}>'
    
    def get_device_info(self):
        if not self.user_agent:
            return {
                'browser': 'Unknown',
                'browser_version': '',
                'os': 'Unknown',
                'os_version': '',
                'device': 'Unknown',
                'platform': 'Unknown',
                'is_mobile': False
            }
        
        try:
            ua = parse(self.user_agent)
            return {
                'browser': ua.browser.family if ua.browser.family else 'Unknown',
                'browser_version': ua.browser.version_string if ua.browser.version_string else '',
                'os': ua.os.family if ua.os.family else 'Unknown',
                'os_version': ua.os.version_string if ua.os.version_string else '',
                'device': ua.device.family if ua.device.family else 'Unknown',
                'platform': ua.device.brand if ua.device.brand else 'Unknown',
                'is_mobile': ua.is_mobile,
                'is_tablet': ua.is_tablet,
                'is_pc': ua.is_pc,
                'is_bot': ua.is_bot,
                'user_agent': self.user_agent
            }
        except:
            return {
                'browser': self._extract_browser_from_ua(),
                'os': self._extract_os_from_ua(),
                'device': self.device_type or 'Unknown',
                'is_mobile': self.device_type in ['mobile', 'phone'],
                'user_agent': self.user_agent
            }
    
    def _extract_browser_from_ua(self):
        ua = self.user_agent.lower() if self.user_agent else ''
        if 'chrome' in ua:
            return 'Chrome'
        elif 'firefox' in ua:
            return 'Firefox'
        elif 'safari' in ua and 'chrome' not in ua:
            return 'Safari'
        elif 'edge' in ua:
            return 'Edge'
        elif 'opera' in ua:
            return 'Opera'
        return 'Unknown'
    
    def _extract_os_from_ua(self):
        ua = self.user_agent.lower() if self.user_agent else ''
        if 'windows' in ua:
            return 'Windows'
        elif 'mac os' in ua or 'macintosh' in ua:
            return 'macOS'
        elif 'linux' in ua:
            return 'Linux'
        elif 'android' in ua:
            return 'Android'
        elif 'iphone' in ua or 'ipad' in ua:
            return 'iOS'
        return 'Unknown'
    
    def get_location_info(self):
        if not self.location:
            return {
                'city': 'Unknown',
                'country': 'Unknown',
                'country_code': '??',
                'region': 'Unknown',
                'isp': 'Unknown',
                'coordinates': None
            }
        
        try:
            if isinstance(self.location, str):
                loc_data = json.loads(self.location)
            else:
                loc_data = self.location
            
            return {
                'city': loc_data.get('city', 'Unknown'),
                'country': loc_data.get('country', 'Unknown'),
                'country_code': loc_data.get('country_code', '??'),
                'region': loc_data.get('region', 'Unknown'),
                'isp': loc_data.get('isp', 'Unknown'),
                'coordinates': loc_data.get('coordinates'),
                'raw': loc_data
            }
        except:
            return {
                'city': 'Unknown',
                'country': self.location if self.location else 'Unknown',
                'country_code': '??',
                'region': 'Unknown',
                'isp': 'Unknown',
                'coordinates': None
            }
    
    def get_duration(self):
        if not self.is_active and self.last_activity:
            end_time = self.last_activity
        else:
            end_time = datetime.utcnow()
        
        delta = end_time - self.created_at
        
        if delta.days > 0:
            return f"{delta.days}d {delta.seconds // 3600}h"
        elif delta.seconds >= 3600:
            hours = delta.seconds // 3600
            minutes = (delta.seconds % 3600) // 60
            return f"{hours}h {minutes}m"
        elif delta.seconds >= 60:
            minutes = delta.seconds // 60
            seconds = delta.seconds % 60
            return f"{minutes}m {seconds}s"
        else:
            return f"{delta.seconds}s"
    
    def is_expired(self):
        if self.expires_at:
            return datetime.utcnow() > self.expires_at
        return (datetime.utcnow() - self.last_activity).days > 30
    
    def get_status(self):
        if not self.is_active:
            return 'terminated'
        elif self.is_expired():
            return 'expired'
        else:
            return 'active'
    
    def set_location(self, city=None, country=None, country_code=None, 
                    region=None, isp=None, coordinates=None):
        location_data = {
            'city': city,
            'country': country,
            'country_code': country_code,
            'region': region,
            'isp': isp,
            'coordinates': coordinates,
            'detected_at': datetime.utcnow().isoformat()
        }
        self.location = json.dumps(location_data)


# =========================================================
# 📝 USER ACTIVITY
# =========================================================

class UserActivity(db.Model):
    __tablename__ = 'user_activities'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    activity_type = db.Column(db.String(50), nullable=False)
    description = db.Column(db.Text, nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.Text, nullable=True)
    activity_metadata = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    
    user = db.relationship(
        'User',
        back_populates='activities'
    )
    
    def __repr__(self):
        return f'<UserActivity {self.activity_type} at {self.created_at}>'


# =========================================================
# ⚠️ ALERTS
# =========================================================

class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(50), nullable=False)
    status = db.Column(db.String(50), nullable=False, default='new')
    
    provider = db.Column(db.String(20), nullable=True)
    resource_name = db.Column(db.String(100))
    resource_type = db.Column(db.String(50))
    resource_id = db.Column(db.String(255), nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    resolved_at = db.Column(db.DateTime, nullable=True)
    
    user = db.relationship(
        'User',
        back_populates='alerts'
    )
    
    def __repr__(self):
        return f'<Alert {self.title} ({self.severity})>'


# =========================================================
# 💰 COST RECORDS
# =========================================================

class CostRecord(db.Model):
    __tablename__ = 'cost_records'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    
    provider = db.Column(db.String(20), nullable=False)
    service_type = db.Column(db.String(50), nullable=False)
    service_name = db.Column(db.String(100), nullable=True)
    amount = db.Column(db.Float, nullable=False)
    currency = db.Column(db.String(3), default='USD')
    
    period_start = db.Column(db.DateTime, nullable=False)
    period_end = db.Column(db.DateTime, nullable=False)
    recorded_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    tags = db.Column(db.JSON, nullable=True)
    
    user = db.relationship(
        'User',
        back_populates='costs'
    )
    
    def __repr__(self):
        return f'<CostRecord {self.service_type}: {self.amount} {self.currency}>'


# =========================================================
# 📋 ACTIVITY LOGS
# =========================================================

class ActivityLog(db.Model):
    __tablename__ = 'activity_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    
    activity_type = db.Column(db.String(50), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    log_metadata = db.Column(db.JSON)
    
    provider = db.Column(db.String(20), nullable=True)
    
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.Text, nullable=True)
    
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    
    user = db.relationship(
        'User',
        back_populates='activity_logs'
    )
    
    def __repr__(self):
        return f'<ActivityLog {self.activity_type} - {self.title}>'


# =========================================================
# 🛡️ SECURITY SCANS
# =========================================================

class SecurityScan(db.Model):
    __tablename__ = 'security_scans'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    
    provider = db.Column(db.String(20), nullable=False)
    scan_type = db.Column(db.String(50), nullable=False)
    scan_name = db.Column(db.String(100), nullable=True)
    
    security_score = db.Column(db.Integer)
    vulnerabilities_found = db.Column(db.Integer, default=0)
    compliance_issues = db.Column(db.Integer, default=0)
    findings_count = db.Column(db.Integer, default=0)
    
    status = db.Column(db.String(20), default='pending')
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    finished_at = db.Column(db.DateTime, nullable=True)
    
    results_summary = db.Column(db.JSON, nullable=True)
    results_details = db.Column(db.JSON, nullable=True)
    scan_metadata = db.Column(db.JSON, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    user = db.relationship(
        'User',
        back_populates='security_scans'
    )
    
    def __repr__(self):
        return f'<SecurityScan {self.scan_type} - {self.status}>'


# =========================================================
# 📋 COMPLIANCE CHECKS
# =========================================================

class ComplianceCheck(db.Model):
    __tablename__ = 'compliance_checks'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    resource_id = db.Column(db.Integer, db.ForeignKey('resources.id', ondelete='CASCADE'), nullable=True)
    
    provider = db.Column(db.String(20), nullable=False)
    standard = db.Column(db.String(50), nullable=False)
    framework = db.Column(db.String(50), nullable=True)
    
    check_id = db.Column(db.String(100), nullable=False)
    check_name = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    
    status = db.Column(db.String(20), nullable=False)
    severity = db.Column(db.String(20))
    
    details = db.Column(db.JSON)
    remediation = db.Column(db.Text, nullable=True)
    
    last_check = db.Column(db.DateTime, default=datetime.utcnow)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    user = db.relationship(
        'User',
        back_populates='compliance_checks'
    )
    
    resource = db.relationship(
        'Resource',
        back_populates='compliance_checks'
    )
    
    def __repr__(self):
        return f'<ComplianceCheck {self.standard}.{self.check_id} - {self.status}>'


# =========================================================
# 🔄 UTILITY FUNCTIONS
# =========================================================

def update_existing_users():
    users = User.query.all()
    for user in users:
        if user.is_active is None:
            user.is_active = True
        if user.email_verified is None:
            user.email_verified = False
        if user.email_notifications is None:
            user.email_notifications = True
        if user.language is None:
            user.language = 'en'
        if user.date_format is None:
            user.date_format = 'MM/DD/YYYY'
        if user.password_changed_at is None:
            user.password_changed_at = user.created_at or datetime.utcnow()
    
    try:
        db.session.commit()
        print(f"Updated {len(users)} users with new fields")
    except Exception as e:
        db.session.rollback()
        print(f"Error updating users: {e}")

def parse_metadata(metadata_text):
    if metadata_text:
        try:
            return json.loads(metadata_text)
        except:
            return {}
    return {}

def serialize_metadata(metadata_dict):
    if metadata_dict:
        return json.dumps(metadata_dict)
    return None