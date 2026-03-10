# routes/cloud_routes.py - Version corrigée pour Azure
from flask import Blueprint, render_template, request, jsonify, current_app, redirect, url_for, flash
from flask_login import login_required, current_user
from datetime import datetime
import json
import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from azure.identity import ClientSecretCredential
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.subscription import SubscriptionClient  # IMPORTANT: Ajouter cet import
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
from google.oauth2 import service_account
from googleapiclient import discovery
from googleapiclient.errors import HttpError
import google.auth.exceptions
import traceback
import re
from itertools import islice  # IMPORTANT: Ajouter cet import pour islice

from app.forms import AzureSetupForm, AWSSetupForm, GCPSetupForm
from app.database import db
from app.models import User, AWSConfig, AzureConfig, GCPConfig, ActivityLog

cloud_bp = Blueprint('cloud', __name__)

# =========================================================
# AWS SETUP ROUTES
# =========================================================

@cloud_bp.route('/setup/aws', methods=['GET', 'POST'])
@login_required
def setup_aws():
    """Setup AWS configuration"""
    
    # Create form instance
    form = AWSSetupForm()
    
    # Get existing config if any
    aws_config = AWSConfig.query.filter_by(user_id=current_user.id).first()
    
    if request.method == 'POST':
        if form.validate_on_submit():
            try:
                # Get form data
                account_name = form.account_name.data
                auth_method = form.auth_method.data
                scan_all_regions = form.scan_all_regions.data
                selected_regions = form.selected_regions.data.split(',') if form.selected_regions.data else []
                
                # Test connection before saving
                if auth_method == 'access_key':
                    test_result = test_aws_connection_logic(
                        auth_method='access_key',
                        access_key=form.access_key.data,
                        secret_key=form.secret_key.data,
                        default_region=form.default_region.data
                    )
                else:
                    test_result = test_aws_connection_logic(
                        auth_method='iam_role',
                        role_arn=form.role_arn.data,
                        external_id=form.external_id.data,
                        default_region='us-east-1'
                    )
                
                if not test_result['success']:
                    flash(f'Connection test failed: {test_result["error"]}', 'danger')
                    return render_template('awssetup.html', 
                                         form=form, 
                                         config=aws_config,
                                         available_regions=AWSConfig.AVAILABLE_REGIONS,
                                         step=1)
                
                # Create or update config
                if aws_config:
                    # Update existing
                    aws_config.account_name = account_name
                    aws_config.scan_all_regions = scan_all_regions
                    aws_config.selected_regions = selected_regions
                    aws_config.connection_status = 'connected'
                    aws_config.is_configured = True
                    aws_config.updated_at = datetime.utcnow()
                    
                    if auth_method == 'access_key':
                        aws_config.access_key = form.access_key.data
                        aws_config.secret_key = form.secret_key.data
                        aws_config.default_region = form.default_region.data
                        aws_config.role_arn = None
                        aws_config.external_id = None
                    else:
                        aws_config.role_arn = form.role_arn.data
                        aws_config.external_id = form.external_id.data
                        aws_config.access_key = None
                        aws_config.secret_key = None
                    
                    # Update account ID from test result
                    if 'account_id' in test_result:
                        aws_config.account_id = test_result['account_id']
                    
                else:
                    # Create new
                    aws_config = AWSConfig(
                        user_id=current_user.id,
                        account_name=account_name,
                        scan_all_regions=scan_all_regions,
                        selected_regions=selected_regions,
                        connection_status='connected',
                        is_configured=True,
                        account_id=test_result.get('account_id')
                    )
                    
                    if auth_method == 'access_key':
                        aws_config.access_key = form.access_key.data
                        aws_config.secret_key = form.secret_key.data
                        aws_config.default_region = form.default_region.data
                    else:
                        aws_config.role_arn = form.role_arn.data
                        aws_config.external_id = form.external_id.data
                    
                    db.session.add(aws_config)
                
                # Update user provider
                current_user.provider = 'aws'
                
                # Log activity
                activity = ActivityLog(
                    user_id=current_user.id,
                    activity_type='cloud_setup',
                    title='AWS Configuration',
                    description=f'AWS account configured successfully: {account_name}',
                    log_metadata={'account_id': test_result.get('account_id'), 'auth_method': auth_method},
                    timestamp=datetime.utcnow()
                )
                db.session.add(activity)
                
                db.session.commit()
                
                flash('AWS configuration saved successfully!', 'success')
                return redirect(url_for('dashboard.dashboard'))
                
            except Exception as e:
                db.session.rollback()
                current_app.logger.error(f"AWS setup error: {str(e)}\n{traceback.format_exc()}")
                flash(f'Error saving AWS configuration: {str(e)}', 'danger')
                return render_template('awssetup.html', 
                                     form=form, 
                                     config=aws_config,
                                     available_regions=AWSConfig.AVAILABLE_REGIONS,
                                     step=1)
        else:
            # Form validation failed
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{getattr(form, field).label.text}: {error}', 'danger')
    
    # GET request - populate form with existing config if any
    if aws_config and request.method == 'GET':
        form.account_name.data = aws_config.account_name
        form.scan_all_regions.data = aws_config.scan_all_regions
        if aws_config.selected_regions:
            form.selected_regions.data = ','.join(aws_config.selected_regions)
        
        if aws_config.access_key:
            form.auth_method.data = 'access_key'
            form.default_region.data = aws_config.default_region
        elif aws_config.role_arn:
            form.auth_method.data = 'iam_role'
            form.role_arn.data = aws_config.role_arn
            form.external_id.data = aws_config.external_id
    
    available_regions = AWSConfig.AVAILABLE_REGIONS
    
    return render_template('awssetup.html',
                         form=form,
                         config=aws_config,
                         available_regions=available_regions,
                         step=1)


# =========================================================
# AZURE SETUP ROUTES
# =========================================================

@cloud_bp.route('/setup/azure', methods=['GET', 'POST'])
@login_required
def setup_azure():
    """Setup Azure configuration"""
    
    # Create form instance
    form = AzureSetupForm()
    
    # Get existing config if any
    azure_config = AzureConfig.query.filter_by(user_id=current_user.id).first()
    
    if request.method == 'POST':
        if form.validate_on_submit():
            try:
                # Get form data
                account_name = form.account_name.data
                subscription_id = form.subscription_id.data
                tenant_id = form.tenant_id.data
                client_id = form.client_id.data
                client_secret = form.client_secret.data
                scan_all_locations = form.scan_all_locations.data
                selected_locations = form.selected_locations.data.split(',') if form.selected_locations.data else []
                
                # Test connection before saving
                test_result = test_azure_connection_logic(
                    subscription_id=subscription_id,
                    tenant_id=tenant_id,
                    client_id=client_id,
                    client_secret=client_secret
                )
                
                if not test_result['success']:
                    flash(f'Connection test failed: {test_result["error"]}', 'danger')
                    return render_template('azuresetup.html', 
                                         form=form, 
                                         config=azure_config,
                                         available_locations=AzureConfig.AVAILABLE_LOCATIONS,
                                         step=1)
                
                # Create or update config
                if azure_config:
                    # Update existing
                    azure_config.account_name = account_name
                    azure_config.subscription_id = subscription_id
                    azure_config.tenant_id = tenant_id
                    azure_config.client_id = client_id
                    azure_config.client_secret = client_secret
                    azure_config.scan_all_locations = scan_all_locations
                    azure_config.selected_locations = selected_locations
                    azure_config.connection_status = 'connected'
                    azure_config.is_configured = True
                    azure_config.updated_at = datetime.utcnow()
                else:
                    # Create new
                    azure_config = AzureConfig(
                        user_id=current_user.id,
                        account_name=account_name,
                        subscription_id=subscription_id,
                        tenant_id=tenant_id,
                        client_id=client_id,
                        client_secret=client_secret,
                        scan_all_locations=scan_all_locations,
                        selected_locations=selected_locations,
                        connection_status='connected',
                        is_configured=True
                    )
                    db.session.add(azure_config)
                
                # Update user provider
                current_user.provider = 'azure'
                
                # Log activity
                activity = ActivityLog(
                    user_id=current_user.id,
                    activity_type='cloud_setup',
                    title='Azure Configuration',
                    description=f'Azure account configured successfully: {account_name}',
                    log_metadata={'subscription_id': subscription_id, 'tenant_id': tenant_id},
                    timestamp=datetime.utcnow()
                )
                db.session.add(activity)
                
                db.session.commit()
                
                flash('Azure configuration saved successfully!', 'success')
                return redirect(url_for('dashboard.dashboard'))
                
            except Exception as e:
                db.session.rollback()
                current_app.logger.error(f"Azure setup error: {str(e)}\n{traceback.format_exc()}")
                flash(f'Error saving Azure configuration: {str(e)}', 'danger')
                return render_template('azuresetup.html', 
                                     form=form, 
                                     config=azure_config,
                                     available_locations=AzureConfig.AVAILABLE_LOCATIONS,
                                     step=1)
        else:
            # Form validation failed
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{getattr(form, field).label.text}: {error}', 'danger')
    
    # GET request - populate form with existing config if any
    if azure_config and request.method == 'GET':
        form.account_name.data = azure_config.account_name
        form.subscription_id.data = azure_config.subscription_id
        form.tenant_id.data = azure_config.tenant_id
        form.client_id.data = azure_config.client_id
        form.scan_all_locations.data = azure_config.scan_all_locations
        if azure_config.selected_locations:
            form.selected_locations.data = ','.join(azure_config.selected_locations)
    
    available_locations = AzureConfig.AVAILABLE_LOCATIONS
    
    return render_template('azuresetup.html',
                         form=form,
                         config=azure_config,
                         available_locations=available_locations,
                         step=1)


# =========================================================
# GCP SETUP ROUTES
# =========================================================

@cloud_bp.route('/setup/gcp', methods=['GET', 'POST'])
@login_required
def setup_gcp():
    """Setup GCP configuration"""
    
    # Create form instance
    form = GCPSetupForm()
    
    # Get existing config if any
    gcp_config = GCPConfig.query.filter_by(user_id=current_user.id).first()
    
    if request.method == 'POST':
        if form.validate_on_submit():
            try:
                # Get form data
                account_name = form.account_name.data
                project_id = form.project_id.data
                scan_all_zones = form.scan_all_zones.data
                selected_zones = form.selected_zones.data.split(',') if form.selected_zones.data else []
                service_account_json = form.service_account_json.data
                
                # Test connection before saving
                test_result = test_gcp_connection_logic(
                    project_id=project_id,
                    service_account_json=service_account_json
                )
                
                if not test_result['success']:
                    flash(f'Connection test failed: {test_result["error"]}', 'danger')
                    return render_template('gcpsetup.html', 
                                         form=form, 
                                         config=gcp_config,
                                         available_zones=GCPConfig.AVAILABLE_ZONES,
                                         step=1)
                
                # Create or update config
                if gcp_config:
                    # Update existing
                    gcp_config.account_name = account_name
                    gcp_config.project_id = project_id
                    gcp_config.service_account_json = service_account_json
                    gcp_config.scan_all_zones = scan_all_zones
                    gcp_config.selected_zones = selected_zones
                    gcp_config.connection_status = 'connected'
                    gcp_config.is_configured = True
                    gcp_config.updated_at = datetime.utcnow()
                else:
                    # Create new
                    gcp_config = GCPConfig(
                        user_id=current_user.id,
                        account_name=account_name,
                        project_id=project_id,
                        service_account_json=service_account_json,
                        scan_all_zones=scan_all_zones,
                        selected_zones=selected_zones,
                        connection_status='connected',
                        is_configured=True
                    )
                    db.session.add(gcp_config)
                
                # Update user provider
                current_user.provider = 'gcp'
                
                # Log activity
                activity = ActivityLog(
                    user_id=current_user.id,
                    activity_type='cloud_setup',
                    title='GCP Configuration',
                    description=f'GCP account configured successfully: {account_name}',
                    log_metadata={'project_id': project_id},
                    timestamp=datetime.utcnow()
                )
                db.session.add(activity)
                
                db.session.commit()
                
                flash('GCP configuration saved successfully!', 'success')
                return redirect(url_for('dashboard.dashboard'))
                
            except Exception as e:
                db.session.rollback()
                current_app.logger.error(f"GCP setup error: {str(e)}\n{traceback.format_exc()}")
                flash(f'Error saving GCP configuration: {str(e)}', 'danger')
                return render_template('gcpsetup.html', 
                                     form=form, 
                                     config=gcp_config,
                                     available_zones=GCPConfig.AVAILABLE_ZONES,
                                     step=1)
        else:
            # Form validation failed
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{getattr(form, field).label.text}: {error}', 'danger')
    
    # GET request - populate form with existing config if any
    if gcp_config and request.method == 'GET':
        form.account_name.data = gcp_config.account_name
        form.project_id.data = gcp_config.project_id
        form.service_account_json.data = gcp_config.service_account_json
        form.scan_all_zones.data = gcp_config.scan_all_zones
        if gcp_config.selected_zones:
            form.selected_zones.data = ','.join(gcp_config.selected_zones)
    
    available_zones = GCPConfig.AVAILABLE_ZONES
    
    return render_template('gcpsetup.html',
                         form=form,
                         config=gcp_config,
                         available_zones=available_zones,
                         step=1)


# =========================================================
# TEST CONNECTION ROUTES
# =========================================================

@cloud_bp.route('/test-aws-connection', methods=['POST'])
@login_required
def test_aws_connection():
    """Test AWS connection before saving"""
    try:
        data = request.get_json()
        
        result = test_aws_connection_logic(
            auth_method=data.get('auth_method', 'access_key'),
            access_key=data.get('access_key'),
            secret_key=data.get('secret_key'),
            default_region=data.get('default_region', 'us-east-1'),
            role_arn=data.get('role_arn'),
            external_id=data.get('external_id')
        )
        
        return jsonify(result)
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

def test_aws_connection_logic(auth_method='access_key', access_key=None, secret_key=None, 
                             default_region='us-east-1', role_arn=None, external_id=None):
    """Test AWS connection logic (reusable)"""
    try:
        if auth_method == 'access_key':
            if not access_key or not secret_key:
                return {'success': False, 'error': 'Access Key ID and Secret Access Key are required'}
            
            # Create session with access keys
            session = boto3.Session(
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
                region_name=default_region
            )
            
        else:  # iam_role
            if not role_arn:
                return {'success': False, 'error': 'Role ARN is required'}
            
            # Create STS client to assume role
            sts_client = boto3.client('sts', region_name=default_region)
            
            assume_role_kwargs = {
                'RoleArn': role_arn,
                'RoleSessionName': 'AutoGuardianSession'
            }
            if external_id:
                assume_role_kwargs['ExternalId'] = external_id
            
            try:
                assumed_role = sts_client.assume_role(**assume_role_kwargs)
                credentials = assumed_role['Credentials']
                
                # Create session with assumed role credentials
                session = boto3.Session(
                    aws_access_key_id=credentials['AccessKeyId'],
                    aws_secret_access_key=credentials['SecretAccessKey'],
                    aws_session_token=credentials['SessionToken'],
                    region_name=default_region
                )
            except ClientError as e:
                return {'success': False, 'error': f'Failed to assume role: {str(e)}'}
        
        # Test connection by getting caller identity
        sts = session.client('sts')
        identity = sts.get_caller_identity()
        
        # Test by listing regions (minimal permission)
        ec2 = session.client('ec2', region_name=default_region)
        regions = ec2.describe_regions()
        
        return {
            'success': True,
            'account_id': identity['Account'],
            'arn': identity['Arn'],
            'user_id': identity['UserId'],
            'regions_count': len(regions['Regions'])
        }
        
    except NoCredentialsError:
        return {'success': False, 'error': 'Invalid AWS credentials'}
    except ClientError as e:
        error_code = e.response.get('Error', {}).get('Code', 'Unknown')
        error_msg = e.response.get('Error', {}).get('Message', str(e))
        
        if error_code == 'InvalidClientTokenId':
            return {'success': False, 'error': 'Invalid AWS Access Key ID'}
        elif error_code == 'SignatureDoesNotMatch':
            return {'success': False, 'error': 'Invalid AWS Secret Access Key'}
        elif error_code == 'AccessDenied':
            return {'success': False, 'error': f'Access denied: {error_msg}'}
        else:
            return {'success': False, 'error': f'AWS Error ({error_code}): {error_msg}'}
    except EndpointConnectionError:
        return {'success': False, 'error': 'Could not connect to AWS endpoint. Check your network.'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

@cloud_bp.route('/test-azure-connection', methods=['POST'])
@login_required
def test_azure_connection():
    """Test Azure connection before saving"""
    try:
        data = request.get_json()
        
        result = test_azure_connection_logic(
            subscription_id=data.get('subscription_id'),
            tenant_id=data.get('tenant_id'),
            client_id=data.get('client_id'),
            client_secret=data.get('client_secret')
        )
        
        return jsonify(result)
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

def test_azure_connection_logic(subscription_id, tenant_id, client_id, client_secret):
    """Test Azure connection logic (reusable) - CORRECTED VERSION with islice"""
    try:
        # Create credentials
        credentials = ClientSecretCredential(
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret
        )
        
        # Test 1: List one resource group (using islice instead of top=1)
        resource_client = ResourceManagementClient(credentials, subscription_id)
        resource_groups = list(islice(resource_client.resource_groups.list(), 1))
        
        # Test 2: Get subscription details using SubscriptionClient
        subscription_client = SubscriptionClient(credentials)
        subscription = subscription_client.subscriptions.get(subscription_id)
        
        # Test 3: List one provider (using islice instead of top=1)
        providers = list(islice(resource_client.providers.list(), 1))
        
        return {
            'success': True,
            'subscription_id': subscription.subscription_id,
            'subscription_name': subscription.display_name,
            'subscription_state': subscription.state,
            'tenant_id': tenant_id,
            'resource_groups_count': len(resource_groups),
            'providers_accessible': len(providers) > 0
        }
        
    except ClientAuthenticationError as e:
        return {'success': False, 'error': f'Authentication failed: {str(e)}'}
    except HttpResponseError as e:
        if e.status_code == 403:
            return {'success': False, 'error': 'Access denied. Check permissions.'}
        elif e.status_code == 404:
            return {'success': False, 'error': 'Subscription not found'}
        else:
            return {'success': False, 'error': f'Azure Error: {str(e)}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

@cloud_bp.route('/test-gcp-connection', methods=['POST'])
@login_required
def test_gcp_connection():
    """Test GCP connection before saving"""
    try:
        data = request.get_json()
        
        result = test_gcp_connection_logic(
            project_id=data.get('project_id'),
            service_account_json=data.get('service_account_json')
        )
        
        return jsonify(result)
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

def test_gcp_connection_logic(project_id, service_account_json):
    """Test GCP connection logic (reusable)"""
    try:
        # Parse service account JSON
        sa_info = json.loads(service_account_json)
        
        # Create credentials
        credentials = service_account.Credentials.from_service_account_info(
            sa_info,
            scopes=['https://www.googleapis.com/auth/cloud-platform']
        )
        
        # Test by listing compute instances (minimal permission)
        service = discovery.build('compute', 'v1', credentials=credentials)
        
        # Try to list instances (will fail if permissions insufficient)
        request = service.instances().aggregatedList(project=project_id, maxResults=1)
        response = request.execute()
        
        # Get project info
        cloud_resource_manager = discovery.build('cloudresourcemanager', 'v1', credentials=credentials)
        project_info = cloud_resource_manager.projects().get(projectId=project_id).execute()
        
        # Get service account email
        client_email = sa_info.get('client_email', 'Unknown')
        
        return {
            'success': True,
            'project_name': project_info.get('name', project_id),
            'project_number': project_info.get('projectNumber'),
            'client_email': client_email,
            'lifecycle_state': project_info.get('lifecycleState')
        }
        
    except json.JSONDecodeError:
        return {'success': False, 'error': 'Invalid JSON format'}
    except google.auth.exceptions.RefreshError as e:
        return {'success': False, 'error': f'Authentication failed: {str(e)}'}
    except HttpError as e:
        if e.resp.status == 403:
            return {'success': False, 'error': 'Access denied. Check permissions.'}
        elif e.resp.status == 404:
            return {'success': False, 'error': 'Project not found'}
        else:
            return {'success': False, 'error': f'GCP Error: {str(e)}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}


# =========================================================
# COMMON SETUP ROUTES
# =========================================================

@cloud_bp.route('/setup')
@login_required
def setup():
    """Redirect to appropriate setup page based on user's provider"""
    if current_user.provider == 'aws':
        return redirect(url_for('cloud.setup_aws'))
    elif current_user.provider == 'azure':
        return redirect(url_for('cloud.setup_azure'))
    elif current_user.provider == 'gcp':
        return redirect(url_for('cloud.setup_gcp'))
    else:
        # If no provider selected, show provider selection page
        return render_template('cloud/provider_select.html')

@cloud_bp.route('/select-provider', methods=['POST'])
@login_required
def select_provider():
    """Select cloud provider during initial setup"""
    provider = request.form.get('provider')
    
    if provider not in ['aws', 'azure', 'gcp']:
        flash('Invalid provider selected', 'danger')
        return redirect(url_for('cloud.setup'))
    
    current_user.provider = provider
    db.session.commit()
    
    # Redirect to appropriate setup page
    if provider == 'aws':
        return redirect(url_for('cloud.setup_aws'))
    elif provider == 'azure':
        return redirect(url_for('cloud.setup_azure'))
    else:  # gcp
        return redirect(url_for('cloud.setup_gcp'))

@cloud_bp.route('/disconnect/<provider>', methods=['POST'])
@login_required
def disconnect_provider(provider):
    """Disconnect a cloud provider"""
    try:
        if provider == 'aws' and current_user.aws_config:
            db.session.delete(current_user.aws_config)
        elif provider == 'azure' and current_user.azure_config:
            db.session.delete(current_user.azure_config)
        elif provider == 'gcp' and current_user.gcp_config:
            db.session.delete(current_user.gcp_config)
        else:
            return jsonify({'success': False, 'error': 'Provider not found'}), 404
        
        # Reset user provider if it's the same
        if current_user.provider == provider:
            current_user.provider = None
        
        # Log activity
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='cloud_disconnect',
            title=f'{provider.upper()} Disconnected',
            description=f'{provider.upper()} account disconnected',
            log_metadata={'provider': provider},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        
        db.session.commit()
        
        return jsonify({'success': True, 'message': f'{provider.upper()} disconnected successfully'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@cloud_bp.route('/config-status')
@login_required
def config_status():
    """Get cloud configuration status"""
    status = {
        'provider': current_user.provider,
        'is_configured': False,
        'connection_status': 'disconnected',
        'last_scan': None
    }
    
    if current_user.provider == 'aws' and current_user.aws_config:
        status['is_configured'] = current_user.aws_config.is_configured
        status['connection_status'] = current_user.aws_config.connection_status
        status['last_scan'] = current_user.aws_config.last_scan_at.isoformat() if current_user.aws_config.last_scan_at else None
        status['account_name'] = current_user.aws_config.account_name
        
    elif current_user.provider == 'azure' and current_user.azure_config:
        status['is_configured'] = current_user.azure_config.is_configured
        status['connection_status'] = current_user.azure_config.connection_status
        status['last_scan'] = current_user.azure_config.last_scan_at.isoformat() if current_user.azure_config.last_scan_at else None
        status['account_name'] = current_user.azure_config.account_name
        
    elif current_user.provider == 'gcp' and current_user.gcp_config:
        status['is_configured'] = current_user.gcp_config.is_configured
        status['connection_status'] = current_user.gcp_config.connection_status
        status['last_scan'] = current_user.gcp_config.last_scan_at.isoformat() if current_user.gcp_config.last_scan_at else None
        status['account_name'] = current_user.gcp_config.account_name
    
    return jsonify(status)


# =========================================================
# HELPER FUNCTIONS
# =========================================================

def get_aws_client(user_id, service='ec2', region=None):
    """Get AWS client for a user"""
    user = User.query.get(user_id)
    if not user or not user.aws_config or not user.aws_config.is_configured:
        return None
    
    config = user.aws_config
    region = region or config.default_region
    
    try:
        if config.role_arn:
            # Assume role
            sts = boto3.client('sts', region_name=region)
            assumed_role = sts.assume_role(
                RoleArn=config.role_arn,
                RoleSessionName='AutoGuardianSession',
                ExternalId=config.external_id if config.external_id else ''
            )
            creds = assumed_role['Credentials']
            
            session = boto3.Session(
                aws_access_key_id=creds['AccessKeyId'],
                aws_secret_access_key=creds['SecretAccessKey'],
                aws_session_token=creds['SessionToken'],
                region_name=region
            )
        else:
            # Use access keys
            session = boto3.Session(
                aws_access_key_id=config.access_key,
                aws_secret_access_key=config.secret_key,
                region_name=region
            )
        
        return session.client(service)
        
    except Exception as e:
        current_app.logger.error(f"Error getting AWS client: {str(e)}")
        return None

def get_azure_client(user_id, client_type='resource'):
    """Get Azure client for a user"""
    user = User.query.get(user_id)
    if not user or not user.azure_config or not user.azure_config.is_configured:
        return None
    
    config = user.azure_config
    
    try:
        credentials = ClientSecretCredential(
            tenant_id=config.tenant_id,
            client_id=config.client_id,
            client_secret=config.client_secret
        )
        
        if client_type == 'resource':
            from azure.mgmt.resource import ResourceManagementClient
            return ResourceManagementClient(credentials, config.subscription_id)
        elif client_type == 'compute':
            from azure.mgmt.compute import ComputeManagementClient
            return ComputeManagementClient(credentials, config.subscription_id)
        elif client_type == 'storage':
            from azure.mgmt.storage import StorageManagementClient
            return StorageManagementClient(credentials, config.subscription_id)
        elif client_type == 'network':
            from azure.mgmt.network import NetworkManagementClient
            return NetworkManagementClient(credentials, config.subscription_id)
        elif client_type == 'subscription':
            from azure.mgmt.subscription import SubscriptionClient
            return SubscriptionClient(credentials)
        else:
            return None
            
    except Exception as e:
        current_app.logger.error(f"Error getting Azure client: {str(e)}")
        return None

def get_gcp_client(user_id, service='compute'):
    """Get GCP client for a user"""
    user = User.query.get(user_id)
    if not user or not user.gcp_config or not user.gcp_config.is_configured:
        return None
    
    config = user.gcp_config
    
    try:
        # Parse service account JSON
        sa_info = json.loads(config.service_account_json)
        
        # Create credentials
        credentials = service_account.Credentials.from_service_account_info(
            sa_info,
            scopes=['https://www.googleapis.com/auth/cloud-platform']
        )
        
        if service == 'compute':
            return discovery.build('compute', 'v1', credentials=credentials)
        elif service == 'storage':
            from google.cloud import storage
            return storage.Client(credentials=credentials, project=config.project_id)
        elif service == 'cloudresourcemanager':
            return discovery.build('cloudresourcemanager', 'v1', credentials=credentials)
        else:
            return None
            
    except Exception as e:
        current_app.logger.error(f"Error getting GCP client: {str(e)}")
        return None


# =========================================================
# REGISTER BLUEPRINT
# =========================================================

def init_app(app):
    """Initialize cloud blueprint with app"""
    app.register_blueprint(cloud_bp, url_prefix='/cloud')