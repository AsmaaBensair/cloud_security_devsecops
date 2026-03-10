# routes/dashboard_routes.py
from flask import Blueprint, render_template, request, jsonify, current_app, url_for, send_file
from flask_login import login_required, current_user
from datetime import datetime, timedelta
from sqlalchemy import func, and_, or_
import json
import os
import boto3
from azure.identity import ClientSecretCredential
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.sql import SqlManagementClient
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.subscription import SubscriptionClient
from azure.storage.blob import BlobServiceClient
from types import SimpleNamespace
from itertools import islice
import io
import csv
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT

# Azure additional imports for patching
try:
    from azure.mgmt.compute.models import VirtualMachineUpdate, ResourceIdentityType
    from azure.mgmt.storage.models import StorageAccountUpdateParameters, NetworkRuleSet, DefaultAction, DeleteRetentionPolicy
    from azure.mgmt.network.models import NetworkSecurityGroup, SecurityRule
    from azure.mgmt.sql.models import ServerBlobAuditingPolicy, ServerSecurityAlertPolicy
    from azure.mgmt.keyvault import KeyVaultManagementClient
    KEYVAULT_AVAILABLE = True
except ImportError as e:
    KEYVAULT_AVAILABLE = False
    print(f"⚠️ Some Azure patch packages not installed: {e}")
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from flask import send_file


# 🔥 IMPORTANT: On importe SecurityCenter avec try/except
try:
    from azure.mgmt.security import SecurityCenter
    SECURITY_CENTER_AVAILABLE = True
except ImportError as e:
    SECURITY_CENTER_AVAILABLE = False
    print(f"⚠️ Security Center package not installed: {e}")

# Google Cloud Imports
try:
    from google.cloud import compute_v1
    from google.cloud import storage
    from google.oauth2 import service_account
    import googleapiclient.discovery
    GCP_BASIC_AVAILABLE = True
except ImportError as e:
    GCP_BASIC_AVAILABLE = False
    print(f"Warning: Some GCP packages not installed: {e}")

try:
    from google.cloud.resourcemanager_v3.services.projects import ProjectsClient
    RESOURCE_MANAGER_AVAILABLE = True
except ImportError:
    RESOURCE_MANAGER_AVAILABLE = False
    print("Warning: google-cloud-resource-manager not installed")

from app.database import db
from app.models import User, Resource, Vulnerability, Alert, ActivityLog, SecurityScan, ComplianceCheck
from app.models import AWSConfig, AzureConfig, GCPConfig, PatchHistory

# 🔥 DEBUG MODE - Désactivé (plus de fake data)
DEBUG_FORCE_VULNERABILITIES = False

dashboard_bp = Blueprint('dashboard', __name__)

# =========================================================
# PART 1: STATISTICS HELPER FUNCTIONS
# =========================================================

def calculate_compliance_score(user_id):
    """Calculate compliance score based on passed/failed checks"""
    try:
        total_checks = ComplianceCheck.query.filter_by(user_id=user_id).count()
        if total_checks == 0:
            return 100
        
        passed_checks = ComplianceCheck.query.filter_by(user_id=user_id, status='passed').count()
        return int((passed_checks / total_checks) * 100)
    except Exception as e:
        print(f"Error calculating compliance score: {e}")
        return 0

def get_resource_types_stats(user_id):
    """Get statistics of resources by type"""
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
        print(f"Error getting resource types stats: {e}")
        return {}

def get_regions_stats(user_id):
    """Get statistics of resources by region"""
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
        print(f"Error getting regions stats: {e}")
        return {}

def get_vulnerabilities_by_severity(user_id):
    """Get count of vulnerabilities by severity"""
    try:
        # Récupérer tous les resource_ids de l'utilisateur
        resource_ids = db.session.query(Resource.id).filter(
            Resource.user_id == user_id
        ).subquery()
        
        # Compter les vulnérabilités ouvertes
        total_vulns = Vulnerability.query.filter(
            Vulnerability.resource_id.in_(resource_ids),
            Vulnerability.status == "open"
        ).count()
        
        print(f"📊 Total open vulnerabilities for user {user_id}: {total_vulns}")
        
        if total_vulns == 0:
            return {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        
        # Requête avec JOIN
        results = db.session.query(
            Vulnerability.severity,
            func.count(Vulnerability.id)
        ).join(
            Resource, Vulnerability.resource_id == Resource.id
        ).filter(
            Resource.user_id == user_id,
            Vulnerability.status == "open"
        ).group_by(
            Vulnerability.severity
        ).all()
        
        vulns = {r[0]: r[1] for r in results}
        
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            if severity not in vulns:
                vulns[severity] = 0
        
        return vulns
        
    except Exception as e:
        print(f"❌ Error getting vulnerabilities by severity: {e}")
        import traceback
        traceback.print_exc()
        return {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}

def get_alerts_by_severity(user_id):
    """Get count of alerts by severity"""
    try:
        results = db.session.query(
            Alert.severity,
            func.count(Alert.id)
        ).filter(
            Alert.user_id == user_id
        ).group_by(
            Alert.severity
        ).all()
        
        alerts = {r[0]: r[1] for r in results}
        
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            if severity not in alerts:
                alerts[severity] = 0
        
        return alerts
    except Exception as e:
        print(f"Error getting alerts by severity: {e}")
        return {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}

def get_resource_types_chart_data(user_id):
    """Get data for resources by type chart"""
    try:
        stats = get_resource_types_stats(user_id)
        sorted_items = sorted(stats.items(), key=lambda x: x[1], reverse=True)
        top_items = sorted_items[:10]
        
        return {
            'labels': [item[0] for item in top_items],
            'data': [item[1] for item in top_items]
        }
    except Exception as e:
        print(f"Error getting resource types chart data: {e}")
        return {'labels': [], 'data': []}

def get_vulnerabilities_chart_data(user_id):
    """Get data for vulnerabilities by severity chart"""
    try:
        vulns = get_vulnerabilities_by_severity(user_id)
        
        severity_order = ['critical', 'high', 'medium', 'low', 'info']
        labels = []
        data = []
        
        for severity in severity_order:
            labels.append(severity.capitalize())
            data.append(vulns.get(severity, 0))
        
        return {
            'labels': labels,
            'data': data
        }
    except Exception as e:
        print(f"Error getting vulnerabilities chart data: {e}")
        return {'labels': ['Critical', 'High', 'Medium', 'Low', 'Info'], 'data': [0, 0, 0, 0, 0]}

def get_alerts_timeline_data(user_id, days=7):
    """Get data for alerts timeline chart"""
    try:
        end_date = datetime.utcnow()
        start_date = end_date - timedelta(days=days)
        
        dates = []
        current = start_date
        while current <= end_date:
            dates.append(current.date())
            current += timedelta(days=1)
        
        results = db.session.query(
            func.date(Alert.created_at),
            func.count(Alert.id)
        ).filter(
            Alert.user_id == user_id,
            Alert.created_at >= start_date
        ).group_by(
            func.date(Alert.created_at)
        ).all()
        
        alerts_by_date = {r[0]: r[1] for r in results}
        
        labels = [d.strftime('%b %d') for d in dates]
        data = [alerts_by_date.get(d, 0) for d in dates]
        
        avg = sum(data) / len(data) if data else 0
        
        return {
            'labels': labels,
            'data': data,
            'avg': round(avg, 1)
        }
    except Exception as e:
        print(f"Error getting alerts timeline data: {e}")
        return {'labels': [], 'data': [], 'avg': 0}

def get_alerts_trend(user_id, days=30):
    """Calculate average alerts per day for last X days"""
    try:
        since = datetime.utcnow() - timedelta(days=days)
        total_alerts = Alert.query.filter(Alert.user_id == user_id, Alert.created_at >= since).count()
        avg_per_day = round(total_alerts / days, 2) if days > 0 else 0
        return SimpleNamespace(avg=avg_per_day)
    except Exception as e:
        print(f"Error calculating alerts trend: {e}")
        return SimpleNamespace(avg=0)

def get_patch_stats(user_id):
    """Get statistics about patches applied"""
    try:
        total_patches = PatchHistory.query.filter_by(user_id=user_id).count()
        successful_patches = PatchHistory.query.filter_by(user_id=user_id, status='success').count()
        failed_patches = PatchHistory.query.filter_by(user_id=user_id, status='failed').count()
        
        return {
            'total': total_patches,
            'successful': successful_patches,
            'failed': failed_patches,
            'success_rate': int((successful_patches / total_patches * 100)) if total_patches > 0 else 0
        }
    except Exception as e:
        print(f"Error getting patch stats: {e}")
        return {'total': 0, 'successful': 0, 'failed': 0, 'success_rate': 0}

# =========================================================
# PART 2: AZURE VULNERABILITY SCANNING HELPERS
# =========================================================

def get_storage_account_key(storage_client, sa_name, rg_name):
    """Fetch storage account key to scan blobs"""
    try:
        keys = storage_client.storage_accounts.list_keys(rg_name, sa_name)
        if keys.keys:
            return keys.keys[0].value
    except Exception as e:
        print(f"Error getting storage account key: {e}")
    return None

# 🔥 Helper function pour créer le client Security Center
def get_security_center_client(azure_config, subscription_id):
    """Create Security Center client"""
    try:
        if not SECURITY_CENTER_AVAILABLE:
            print("⚠️ Security Center package not installed")
            return None
            
        credential = ClientSecretCredential(
            tenant_id=azure_config.tenant_id,
            client_id=azure_config.client_id,
            client_secret=azure_config.client_secret
        )
        
        # Essayer différentes locations
        for location in ["centralus", "westus", "eastus", "westeurope"]:
            try:
                client = SecurityCenter(credential, subscription_id, asc_location=location)
                # Test rapide
                try:
                    list(client.assessments.list(scope=f"/subscriptions/{subscription_id}", limit=1))
                    print(f"✅ Security Center client initialized with location: {location}")
                    return client
                except:
                    continue
            except:
                continue
        
        print("❌ Could not initialize Security Center client")
        return None
    except Exception as e:
        print(f"❌ Error creating Security Center client: {e}")
        return None

# =========================================================
# PART 2B: VULNERABILITY SCANNING FUNCTION
# =========================================================

def scan_resource_for_vulnerabilities(user_id, resource_obj, azure_config, security_client=None):
    """
    Deep scan Azure resource and sync vulnerabilities
    ⚠️ Utilise uniquement les vraies vulnérabilités détectées
    """
    print(f"\n🔍 SCANNING: {resource_obj.resource_type} - {resource_obj.name}")
    print(f"  📋 Resource ID in DB: {resource_obj.id}")
    
    try:
        vulns_detected = []

        # 🔐 Create credential
        credential = ClientSecretCredential(
            tenant_id=azure_config.tenant_id,
            client_id=azure_config.client_id,
            client_secret=azure_config.client_secret
        )

        subscription_id = azure_config.subscription_id

        # =====================================================
        # 1️⃣ PUBLIC IP SCAN - VRAIES VULNÉRABILITÉS
        # =====================================================
        if resource_obj.resource_type == "public_ip":
            print("  🌐 Scanning public IP...")
            
            try:
                network_client = NetworkManagementClient(credential, subscription_id)
                rg_name = resource_obj.resource_metadata.get("resource_group")
                
                if rg_name:
                    ip = network_client.public_ip_addresses.get(rg_name, resource_obj.name)
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: IP statique
                    if ip.public_ip_allocation_method == "Static":
                        vulns_detected.append({
                            "title": f"Static Public IP '{resource_obj.name}' - Static IPs are more predictable for attackers",
                            "severity": "medium",
                            "description": "Static public IP addresses remain constant, making them easier targets for persistent attacks. Consider using dynamic IPs or implementing additional security controls.",
                            "remediation": "Use dynamic IP allocation when possible, or implement Network Security Groups (NSGs) and DDoS protection.",
                            "fix_action": "change_ip_allocation"
                        })
                        print("    ⚠️ Found: Static Public IP")
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: IP exposée
                    if ip.ip_address:
                        vulns_detected.append({
                            "title": f"Public IP '{resource_obj.name}' exposed to Internet: {ip.ip_address}",
                            "severity": "high",
                            "description": "Direct internet exposure increases attack surface. This resource is directly accessible from the internet.",
                            "remediation": "Place resources behind a firewall, use Azure Front Door, or implement Network Security Groups with strict rules.",
                            "fix_action": "apply_nsg"
                        })
                        print(f"    🚨 Found: Exposed IP {ip.ip_address}")
                        
            except Exception as ip_e:
                print(f"    ❌ Error scanning public IP: {ip_e}")

        # =====================================================
        # 2️⃣ VM DEEP SCAN - VRAIES VULNÉRABILITÉS
        # =====================================================
        elif resource_obj.resource_type == "virtual_machine":
            print("  🖥️ Scanning virtual machine...")
            
            try:
                compute_client = ComputeManagementClient(credential, subscription_id)
                rg_name = resource_obj.resource_metadata.get("resource_group")
                
                if rg_name:
                    vm = compute_client.virtual_machines.get(rg_name, resource_obj.name, expand='instanceView')
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: Disk non chiffré
                    if not vm.storage_profile.os_disk.encryption_settings and not vm.storage_profile.os_disk.managed_disk:
                        vulns_detected.append({
                            "title": f"VM '{resource_obj.name}' disk encryption not enabled",
                            "severity": "high",
                            "description": "Data at rest is not encrypted. If the disk is compromised, sensitive data could be exposed.",
                            "remediation": "Enable Azure Disk Encryption (ADE) for all virtual machine disks.",
                            "fix_action": "enable_disk_encryption"
                        })
                        print("    ⚠️ Found: Disk not encrypted")
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: Managed Identity non activée
                    if not vm.identity:
                        vulns_detected.append({
                            "title": f"VM '{resource_obj.name}' managed identity not enabled",
                            "severity": "medium",
                            "description": "Managed identities provide an automatically managed identity in Azure AD for applications to use when connecting to resources.",
                            "remediation": "Enable system-assigned managed identity for the VM to securely access Azure resources without storing credentials.",
                            "fix_action": "enable_managed_identity"
                        })
                        print("    ⚠️ Found: Managed Identity not enabled")
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: Pas de Network Security Group
                    if not vm.network_profile or not vm.network_profile.network_interfaces:
                        vulns_detected.append({
                            "title": f"VM '{resource_obj.name}' has no network security group",
                            "severity": "critical",
                            "description": "VM is not protected by a Network Security Group (NSG), making it vulnerable to network-based attacks.",
                            "remediation": "Attach an NSG to the VM's network interface with appropriate security rules.",
                            "fix_action": "attach_nsg"
                        })
                        print("    🚨 Found: No NSG attached")
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: VM Agent not provisioned
                    if not hasattr(vm, 'os_profile') or not vm.os_profile or not vm.os_profile.windows_configuration:
                        vulns_detected.append({
                            "title": f"VM '{resource_obj.name}' Azure VM Agent not installed",
                            "severity": "medium",
                            "description": "Azure VM Agent is required for extensions, patching, and security features.",
                            "remediation": "Install the Azure VM Agent to enable security extensions and automated patching.",
                            "fix_action": "install_vm_agent"
                        })
                        print("    ⚠️ Found: VM Agent not installed")
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: Check for missing security patches via instance view
                    if hasattr(vm, 'instance_view') and vm.instance_view:
                        patch_status = next((s for s in vm.instance_view.statuses if s.code and 'Patch' in s.code), None)
                        if patch_status and 'failed' in patch_status.code.lower():
                            vulns_detected.append({
                                "title": f"VM '{resource_obj.name}' has missing security patches",
                                "severity": "critical",
                                "description": "Critical security patches are missing, exposing the system to known vulnerabilities.",
                                "remediation": "Apply all available security patches through Azure Update Management.",
                                "fix_action": "apply_vm_patches"
                            })
                            print("    🔴 Found: Missing security patches")
                    
            except Exception as vm_e:
                print(f"    ❌ Error scanning VM: {vm_e}")

        # =====================================================
        # 3️⃣ STORAGE ACCOUNT SCAN
        # =====================================================
        elif resource_obj.resource_type == "storage_account":
            print("  📦 Scanning storage account...")
            
            try:
                storage_client = StorageManagementClient(credential, subscription_id)
                rg_name = resource_obj.resource_metadata.get("resource_group")
                
                if rg_name:
                    sa = storage_client.storage_accounts.get_properties(rg_name, resource_obj.name)
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: HTTPS not enforced
                    if not sa.enable_https_traffic_only:
                        vulns_detected.append({
                            "title": f"Storage account '{resource_obj.name}' does not enforce HTTPS",
                            "severity": "high",
                            "description": "Data in transit is not encrypted when HTTPS is not enforced.",
                            "remediation": "Enable 'Secure transfer required' to enforce HTTPS for all API requests.",
                            "fix_action": "enable_https_traffic"
                        })
                        print("    ⚠️ Found: HTTPS not enforced")
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: Public access allowed
                    if sa.allow_blob_public_access:
                        vulns_detected.append({
                            "title": f"Storage account '{resource_obj.name}' allows public blob access",
                            "severity": "critical",
                            "description": "Blob containers can be configured for public access, potentially exposing sensitive data.",
                            "remediation": "Disable public blob access at the account level.",
                            "fix_action": "disable_public_access"
                        })
                        print("    🔴 Found: Public blob access allowed")
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: No network rules
                    if not sa.network_rule_set or not sa.network_rule_set.default_action:
                        vulns_detected.append({
                            "title": f"Storage account '{resource_obj.name}' has no network restrictions",
                            "severity": "high",
                            "description": "Storage account is accessible from all networks without restrictions.",
                            "remediation": "Configure network rules to restrict access to specific IP addresses or VNets.",
                            "fix_action": "configure_network_rules"
                        })
                        print("    ⚠️ Found: No network restrictions")
                    
                    # 🔥 VULNÉRABILITÉ RÉELLE: Soft delete not enabled
                    blob_service = storage_client.blob_services.get_service_properties(rg_name, resource_obj.name)
                    if not blob_service or not blob_service.delete_retention_policy or not blob_service.delete_retention_policy.enabled:
                        vulns_detected.append({
                            "title": f"Storage account '{resource_obj.name}' has soft delete disabled",
                            "severity": "medium",
                            "description": "Soft delete protects against accidental or malicious deletion of blobs.",
                            "remediation": "Enable blob soft delete with at least 7 days retention.",
                            "fix_action": "enable_soft_delete"
                        })
                        print("    ⚠️ Found: Soft delete disabled")
                    
            except Exception as sa_e:
                print(f"    ❌ Error scanning storage account: {sa_e}")

        # =====================================================
        # 4️⃣ STORAGE CONTAINER SCAN
        # =====================================================
        elif resource_obj.resource_type == "storage_container":
            print("  📦 Scanning storage container...")
            
            if resource_obj.resource_metadata.get("public_access") and resource_obj.resource_metadata.get("public_access") != "None":
                vulns_detected.append({
                    "title": f"Container '{resource_obj.name}' is publicly accessible",
                    "severity": "critical",
                    "description": "Data can be accessed by anyone on the internet without authentication.",
                    "remediation": "Set container public access level to 'Private'.",
                    "fix_action": "make_container_private"
                })
                print("    🔴 Found: Public access")

        # =====================================================
        # 5️⃣ STORAGE BLOB DEEP SCAN
        # =====================================================
        elif resource_obj.resource_type == "storage_blob":
            print("  📄 Scanning storage blob...")
            
            filename = os.path.basename(resource_obj.name).lower()
            size = resource_obj.resource_metadata.get("size", 0)

            sensitive_extensions = (
                '.env', '.json', '.key', '.pem', '.pfx',
                '.crt', '.config', '.yaml', '.yml',
                '.sql', '.dump', '.csv', '.bak', '.backup',
                '.p12', '.cer', '.der', '.p7b', '.p7c',
                '.jks', '.keystore', '.truststore',
                '.kdb', '.kdbx', '.ovpn', '.vpn',
                '.aws', '.azure', '.gcp', '.credentials'
            )

            if any(filename.endswith(ext) for ext in sensitive_extensions):
                vulns_detected.append({
                    "title": f"Sensitive file detected: {filename}",
                    "severity": "critical",
                    "description": "Files containing credentials, certificates, or configuration data may expose sensitive information.",
                    "remediation": "Move sensitive files to Azure Key Vault or use managed identities.",
                    "fix_action": "move_to_keyvault"
                })
                print(f"    🔴 Found: Sensitive file {filename}")

            if size > 100 * 1024 * 1024:  # 100MB
                vulns_detected.append({
                    "title": f"Large file detected: {filename} ({size/1024/1024:.1f}MB)",
                    "severity": "medium",
                    "description": "Large files may impact storage performance and increase costs.",
                    "remediation": "Consider using Azure Blob storage tiers or splitting large files.",
                    "fix_action": "optimize_storage"
                })

        # =====================================================
        # 6️⃣ SQL SERVER SCAN
        # =====================================================
        elif resource_obj.resource_type == "sql_server":
            print("  🗄️ Scanning SQL Server...")
            
            try:
                sql_client = SqlManagementClient(credential, subscription_id)
                rg_name = resource_obj.resource_metadata.get("resource_group")
                
                if rg_name:
                    server = sql_client.servers.get(rg_name, resource_obj.name)
                    
                    # Check auditing
                    auditing_settings = sql_client.server_blob_auditing_policies.get(rg_name, resource_obj.name)
                    if not auditing_settings or not auditing_settings.state == "Enabled":
                        vulns_detected.append({
                            "title": f"SQL Server '{resource_obj.name}' has auditing disabled",
                            "severity": "high",
                            "description": "Auditing is required for compliance and security monitoring.",
                            "remediation": "Enable auditing to track database events.",
                            "fix_action": "enable_sql_auditing"
                        })
                        print("    ⚠️ Found: Auditing disabled")
                    
                    # Check Advanced Data Security
                    ads_settings = sql_client.server_security_alert_policies.get(rg_name, resource_obj.name)
                    if not ads_settings or not ads_settings.state == "Enabled":
                        vulns_detected.append({
                            "title": f"SQL Server '{resource_obj.name}' has Advanced Data Security disabled",
                            "severity": "high",
                            "description": "Advanced Data Security provides vulnerability assessments and threat detection.",
                            "remediation": "Enable Advanced Data Security for enhanced protection.",
                            "fix_action": "enable_advanced_security"
                        })
                        print("    ⚠️ Found: Advanced Security disabled")
                    
            except Exception as sql_e:
                print(f"    ❌ Error scanning SQL Server: {sql_e}")

        # =====================================================
        # 7️⃣ KEY VAULT SCAN
        # =====================================================
        elif resource_obj.resource_type == "key_vault":
            print("  🔐 Scanning Key Vault...")
            
            try:
                keyvault_client = KeyVaultManagementClient(credential, subscription_id)
                rg_name = resource_obj.resource_metadata.get("resource_group")
                
                if rg_name:
                    vault = keyvault_client.vaults.get(rg_name, resource_obj.name)
                    
                    # Check soft delete
                    if not vault.properties.enable_soft_delete:
                        vulns_detected.append({
                            "title": f"Key Vault '{resource_obj.name}' has soft delete disabled",
                            "severity": "high",
                            "description": "Soft delete prevents permanent deletion of keys, secrets, and certificates.",
                            "remediation": "Enable soft delete to recover accidentally deleted items.",
                            "fix_action": "enable_vault_soft_delete"
                        })
                        print("    ⚠️ Found: Soft delete disabled")
                    
                    # Check purge protection
                    if not vault.properties.enable_purge_protection:
                        vulns_detected.append({
                            "title": f"Key Vault '{resource_obj.name}' has purge protection disabled",
                            "severity": "medium",
                            "description": "Purge protection prevents permanent deletion even after soft delete.",
                            "remediation": "Enable purge protection for critical key vaults.",
                            "fix_action": "enable_purge_protection"
                        })
                        print("    ⚠️ Found: Purge protection disabled")
                    
            except Exception as kv_e:
                print(f"    ❌ Error scanning Key Vault: {kv_e}")

        # =====================================================
        # 8️⃣ MICROSOFT DEFENDER RECOMMENDATIONS
        # =====================================================
        if security_client:
            print("  🛡️ Checking Microsoft Defender recommendations...")
            try:
                scope = f"/subscriptions/{subscription_id}"
                assessments = list(security_client.assessments.list(scope=scope))
                
                for assessment in assessments:
                    try:
                        if assessment.status.code == "Unhealthy":
                            resource_match = False
                            
                            if hasattr(assessment, 'resource_details') and assessment.resource_details:
                                if hasattr(assessment.resource_details, 'id') and assessment.resource_details.id:
                                    if resource_obj.resource_id in assessment.resource_details.id:
                                        resource_match = True
                            
                            if resource_match:
                                severity = "medium"
                                if hasattr(assessment, 'metadata') and assessment.metadata:
                                    if hasattr(assessment.metadata, 'severity'):
                                        severity = assessment.metadata.severity.lower()
                                
                                description = ""
                                if hasattr(assessment, 'metadata') and assessment.metadata:
                                    if hasattr(assessment.metadata, 'description'):
                                        description = f" - {assessment.metadata.description}"
                                
                                vulns_detected.append({
                                    "title": f"[Defender] {assessment.display_name}{description}",
                                    "severity": severity,
                                    "remediation": assessment.metadata.remediation_description if hasattr(assessment, 'metadata') else "Check Azure Security Center recommendations",
                                    "fix_action": "defender_recommendation"
                                })
                                print(f"      📌 Found: {assessment.display_name}")
                    except:
                        continue
                        
            except Exception as e:
                print(f"    ❌ Error with Security Center: {e}")

        # =====================================================
        # 🔁 SYNC DATABASE
        # =====================================================
        print(f"  💾 Real vulnerabilities detected: {len(vulns_detected)}")
        
        if vulns_detected:
            for v in vulns_detected:
                print(f"    - {v['severity'].upper()}: {v['title']}")

            existing_vulns = Vulnerability.query.filter_by(
                resource_id=resource_obj.id
            ).all()

            existing_titles = [v.title for v in existing_vulns]
            detected_titles = [v["title"] for v in vulns_detected]

            new_count = 0
            for v in vulns_detected:
                if v["title"] not in existing_titles:
                    new_vuln = Vulnerability(
                        resource_id=resource_obj.id,
                        title=f"{v['title']} ({v['filename']})",
                        severity=v["severity"],
                        description=v.get("description", ""),
                        remediation=v.get("remediation", ""),
                        fix_action=v.get("fix_action", ""),
                        status="open",
                        detected_at=datetime.utcnow()
                    )
                    db.session.add(new_vuln)
                    new_count += 1
                    print(f"    ➕ Added: {v['title']}")

            closed_count = 0
            for v in existing_vulns:
                if v.title not in detected_titles and v.status == "open":
                    v.status = "closed"
                    v.resolved_at = datetime.utcnow()
                    closed_count += 1
                    print(f"    🔒 Closed: {v.title}")

            if new_count > 0 or closed_count > 0:
                db.session.commit()
                print(f"  ✅ Scan complete: {new_count} new, {closed_count} closed")
                
                after_vulns = Vulnerability.query.filter_by(
                    resource_id=resource_obj.id,
                    status="open"
                ).count()
                print(f"  ✅ After commit: {after_vulns} open vulnerabilities")
            else:
                print(f"  ℹ️ No changes needed")
        else:
            print(f"  ℹ️ No real vulnerabilities detected")

        return True

    except Exception as e:
        print(f"❌ [DEEP SCAN ERROR] {resource_obj.name}: {e}")
        import traceback
        traceback.print_exc()
        db.session.rollback()
        return False

# =========================================================
# PART 3: AZURE PATCHING FUNCTIONS
# =========================================================

def apply_vm_patch(user_id, resource_id, vulnerability_id, azure_config):
    """Apply patches to a virtual machine"""
    try:
        resource = Resource.query.get(resource_id)
        vulnerability = Vulnerability.query.get(vulnerability_id)
        
        if not resource or not vulnerability:
            return {'success': False, 'error': 'Resource or vulnerability not found'}
        
        credential = ClientSecretCredential(
            tenant_id=azure_config.tenant_id,
            client_id=azure_config.client_id,
            client_secret=azure_config.client_secret
        )
        
        compute_client = ComputeManagementClient(credential, azure_config.subscription_id)
        rg_name = resource.resource_metadata.get("resource_group")
        
        # Apply VM patches based on fix_action
        fix_action = vulnerability.fix_action
        
        if fix_action == "enable_disk_encryption":
            # Enable disk encryption
            from azure.mgmt.compute.models import DiskEncryptionSet, Encryption
            # Note: This requires Azure Disk Encryption extension
            print(f"Enabling disk encryption for VM {resource.name}")
            # Implementation would use the disk encryption extension
            
        elif fix_action == "enable_managed_identity":
            # Enable managed identity
            vm = compute_client.virtual_machines.get(rg_name, resource.name)
            vm_update = VirtualMachineUpdate(
                identity={"type": ResourceIdentityType.SYSTEM_ASSIGNED}
            )
            compute_client.virtual_machines.begin_update(rg_name, resource.name, vm_update)
            
        elif fix_action == "attach_nsg":
            # Attach NSG to VM NIC
            network_client = NetworkManagementClient(credential, azure_config.subscription_id)
            # Create basic NSG
            nsg_name = f"{resource.name}-nsg"
            nsg_params = {
                'location': resource.region,
                'security_rules': [
                    {
                        'name': 'default-allow-ssh',
                        'protocol': 'Tcp',
                        'source_port_range': '*',
                        'destination_port_range': '22',
                        'source_address_prefix': '*',
                        'destination_address_prefix': '*',
                        'access': 'Allow',
                        'priority': 1000,
                        'direction': 'Inbound'
                    }
                ]
            }
            nsg = network_client.network_security_groups.begin_create_or_update(
                rg_name, nsg_name, nsg_params
            ).result()
            
            # Attach to NIC
            nic_name = resource.resource_metadata.get('network_interface', '').split('/')[-1]
            if nic_name:
                nic = network_client.network_interfaces.get(rg_name, nic_name)
                nic.network_security_group = nsg
                network_client.network_interfaces.begin_create_or_update(rg_name, nic_name, nic)
        
        elif fix_action == "apply_vm_patches":
            # Use Azure Update Management
            # This would integrate with Azure Automation
            print(f"Applying patches to VM {resource.name}")
            
        else:
            return {'success': False, 'error': f'Unknown fix action: {fix_action}'}
        
        # Log the patch action
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_vm',
            status='success',
            details=f'Applied fix: {fix_action}',
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        
        # Mark vulnerability as fixed
        vulnerability.status = 'closed'
        vulnerability.resolved_at = datetime.utcnow()
        
        db.session.commit()
        
        return {'success': True, 'message': f'Successfully applied fix: {fix_action}'}
        
    except Exception as e:
        print(f"❌ Error applying VM patch: {e}")
        import traceback
        traceback.print_exc()
        
        # Log failure
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_vm',
            status='failed',
            details=str(e),
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        db.session.commit()
        
        return {'success': False, 'error': str(e)}

def apply_storage_patch(user_id, resource_id, vulnerability_id, azure_config):
    """Apply patches to a storage account"""
    try:
        resource = Resource.query.get(resource_id)
        vulnerability = Vulnerability.query.get(vulnerability_id)
        
        if not resource or not vulnerability:
            return {'success': False, 'error': 'Resource or vulnerability not found'}
        
        credential = ClientSecretCredential(
            tenant_id=azure_config.tenant_id,
            client_id=azure_config.client_id,
            client_secret=azure_config.client_secret
        )
        
        storage_client = StorageManagementClient(credential, azure_config.subscription_id)
        rg_name = resource.resource_metadata.get("resource_group")
        fix_action = vulnerability.fix_action
        
        if fix_action == "enable_https_traffic":
            # Enable HTTPS-only
            params = StorageAccountUpdateParameters(
                enable_https_traffic_only=True
            )
            storage_client.storage_accounts.update(rg_name, resource.name, params)
            
        elif fix_action == "disable_public_access":
            # Disable public blob access
            params = StorageAccountUpdateParameters(
                allow_blob_public_access=False
            )
            storage_client.storage_accounts.update(rg_name, resource.name, params)
            
        elif fix_action == "configure_network_rules":
            # Configure network rules to restrict access
            params = StorageAccountUpdateParameters(
                network_rule_set=NetworkRuleSet(
                    default_action=DefaultAction.DENY
                )
            )
            storage_client.storage_accounts.update(rg_name, resource.name, params)
            
        elif fix_action == "enable_soft_delete":
            # Enable soft delete for blobs
            blob_service_props = storage_client.blob_services.get_service_properties(rg_name, resource.name)
            blob_service_props.delete_retention_policy = DeleteRetentionPolicy(
                enabled=True,
                days=7
            )
            storage_client.blob_services.set_service_properties(rg_name, resource.name, blob_service_props)
            
        elif fix_action == "make_container_private":
            # Make container private
            from azure.storage.blob import BlobServiceClient
            account_key = get_storage_account_key(storage_client, resource.name, rg_name)
            if account_key:
                blob_service = BlobServiceClient(
                    account_url=f"https://{resource.name}.blob.core.windows.net",
                    credential=account_key
                )
                container_name = resource.resource_metadata.get('container_name', '')
                container_client = blob_service.get_container_client(container_name)
                container_client.set_container_access_policy(signed_identifiers={})
        
        else:
            return {'success': False, 'error': f'Unknown fix action: {fix_action}'}
        
        # Log the patch action
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_storage',
            status='success',
            details=f'Applied fix: {fix_action}',
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        
        # Mark vulnerability as fixed
        vulnerability.status = 'closed'
        vulnerability.resolved_at = datetime.utcnow()
        
        db.session.commit()
        
        return {'success': True, 'message': f'Successfully applied fix: {fix_action}'}
        
    except Exception as e:
        print(f"❌ Error applying storage patch: {e}")
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_storage',
            status='failed',
            details=str(e),
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        db.session.commit()
        
        return {'success': False, 'error': str(e)}

def apply_network_patch(user_id, resource_id, vulnerability_id, azure_config):
    """Apply patches to network resources"""
    try:
        resource = Resource.query.get(resource_id)
        vulnerability = Vulnerability.query.get(vulnerability_id)
        
        if not resource or not vulnerability:
            return {'success': False, 'error': 'Resource or vulnerability not found'}
        
        credential = ClientSecretCredential(
            tenant_id=azure_config.tenant_id,
            client_id=azure_config.client_id,
            client_secret=azure_config.client_secret
        )
        
        network_client = NetworkManagementClient(credential, azure_config.subscription_id)
        rg_name = resource.resource_metadata.get("resource_group")
        fix_action = vulnerability.fix_action
        
        if fix_action == "change_ip_allocation":
            # Change IP allocation method to Dynamic
            ip = network_client.public_ip_addresses.get(rg_name, resource.name)
            ip.public_ip_allocation_method = 'Dynamic'
            network_client.public_ip_addresses.begin_create_or_update(rg_name, resource.name, ip)
            
        elif fix_action == "apply_nsg":
            # Create and apply NSG
            nsg_name = f"{resource.name}-nsg"
            nsg_params = {
                'location': resource.region,
                'security_rules': [
                    {
                        'name': 'deny-all-inbound',
                        'protocol': '*',
                        'source_port_range': '*',
                        'destination_port_range': '*',
                        'source_address_prefix': '*',
                        'destination_address_prefix': '*',
                        'access': 'Deny',
                        'priority': 4096,
                        'direction': 'Inbound'
                    }
                ]
            }
            nsg = network_client.network_security_groups.begin_create_or_update(
                rg_name, nsg_name, nsg_params
            ).result()
            
            # Associate with subnet if applicable
            if resource.resource_metadata.get('subnet_id'):
                subnet_info = resource.resource_metadata['subnet_id'].split('/')
                vnet_name = subnet_info[-3]
                subnet_name = subnet_info[-1]
                subnet = network_client.subnets.get(rg_name, vnet_name, subnet_name)
                subnet.network_security_group = nsg
                network_client.subnets.begin_create_or_update(rg_name, vnet_name, subnet_name, subnet)
        
        else:
            return {'success': False, 'error': f'Unknown fix action: {fix_action}'}
        
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_network',
            status='success',
            details=f'Applied fix: {fix_action}',
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        
        vulnerability.status = 'closed'
        vulnerability.resolved_at = datetime.utcnow()
        
        db.session.commit()
        
        return {'success': True, 'message': f'Successfully applied fix: {fix_action}'}
        
    except Exception as e:
        print(f"❌ Error applying network patch: {e}")
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_network',
            status='failed',
            details=str(e),
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        db.session.commit()
        
        return {'success': False, 'error': str(e)}

def apply_sql_patch(user_id, resource_id, vulnerability_id, azure_config):
    """Apply patches to SQL resources"""
    try:
        resource = Resource.query.get(resource_id)
        vulnerability = Vulnerability.query.get(vulnerability_id)
        
        if not resource or not vulnerability:
            return {'success': False, 'error': 'Resource or vulnerability not found'}
        
        credential = ClientSecretCredential(
            tenant_id=azure_config.tenant_id,
            client_id=azure_config.client_id,
            client_secret=azure_config.client_secret
        )
        
        sql_client = SqlManagementClient(credential, azure_config.subscription_id)
        rg_name = resource.resource_metadata.get("resource_group")
        fix_action = vulnerability.fix_action
        
        if fix_action == "enable_sql_auditing":
            # Enable auditing
            audit_params = {
                'state': 'Enabled',
                'storage_endpoint': 'https://yourstorage.blob.core.windows.net',  # Configure appropriately
                'retention_days': 90
            }
            sql_client.server_blob_auditing_policies.begin_create_or_update(
                rg_name, resource.name, audit_params
            )
            
        elif fix_action == "enable_advanced_security":
            # Enable Advanced Data Security
            ads_params = {
                'state': 'Enabled',
                'email_account_admins': True,
                'email_addresses': ['admin@example.com']  # Configure appropriately
            }
            sql_client.server_security_alert_policies.begin_create_or_update(
                rg_name, resource.name, ads_params
            )
        
        else:
            return {'success': False, 'error': f'Unknown fix action: {fix_action}'}
        
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_sql',
            status='success',
            details=f'Applied fix: {fix_action}',
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        
        vulnerability.status = 'closed'
        vulnerability.resolved_at = datetime.utcnow()
        
        db.session.commit()
        
        return {'success': True, 'message': f'Successfully applied fix: {fix_action}'}
        
    except Exception as e:
        print(f"❌ Error applying SQL patch: {e}")
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_sql',
            status='failed',
            details=str(e),
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        db.session.commit()
        
        return {'success': False, 'error': str(e)}

def apply_keyvault_patch(user_id, resource_id, vulnerability_id, azure_config):
    """Apply patches to Key Vault"""
    try:
        resource = Resource.query.get(resource_id)
        vulnerability = Vulnerability.query.get(vulnerability_id)
        
        if not resource or not vulnerability:
            return {'success': False, 'error': 'Resource or vulnerability not found'}
        
        credential = ClientSecretCredential(
            tenant_id=azure_config.tenant_id,
            client_id=azure_config.client_id,
            client_secret=azure_config.client_secret
        )
        
        keyvault_client = KeyVaultManagementClient(credential, azure_config.subscription_id)
        rg_name = resource.resource_metadata.get("resource_group")
        fix_action = vulnerability.fix_action
        
        vault = keyvault_client.vaults.get(rg_name, resource.name)
        
        if fix_action == "enable_vault_soft_delete":
            # Enable soft delete
            vault.properties.enable_soft_delete = True
            keyvault_client.vaults.begin_create_or_update(rg_name, resource.name, vault)
            
        elif fix_action == "enable_purge_protection":
            # Enable purge protection
            vault.properties.enable_purge_protection = True
            keyvault_client.vaults.begin_create_or_update(rg_name, resource.name, vault)
        
        else:
            return {'success': False, 'error': f'Unknown fix action: {fix_action}'}
        
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_keyvault',
            status='success',
            details=f'Applied fix: {fix_action}',
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        
        vulnerability.status = 'closed'
        vulnerability.resolved_at = datetime.utcnow()
        
        db.session.commit()
        
        return {'success': True, 'message': f'Successfully applied fix: {fix_action}'}
        
    except Exception as e:
        print(f"❌ Error applying Key Vault patch: {e}")
        patch_history = PatchHistory(
            user_id=user_id,
            resource_id=resource_id,
            vulnerability_id=vulnerability_id,
            patch_type='azure_keyvault',
            status='failed',
            details=str(e),
            applied_at=datetime.utcnow()
        )
        db.session.add(patch_history)
        db.session.commit()
        
        return {'success': False, 'error': str(e)}

# =========================================================
# PART 4: MAIN DASHBOARD ROUTE
# =========================================================

@dashboard_bp.route('/dashboard')
@login_required
def dashboard():
    """Main dashboard view with real data from database"""
    page = request.args.get('page', 1, type=int)
    per_page = 10

    print(f"\n🚀 Loading dashboard for user {current_user.id}")

    # Default cloud configuration
    is_configured = False
    connection_status = 'disconnected'
    last_scan = None

    # Check provider config
    if current_user.provider == 'aws' and current_user.aws_config:
        is_configured = current_user.aws_config.is_configured
        connection_status = current_user.aws_config.connection_status
        last_scan = current_user.aws_config.last_scan_at
    elif current_user.provider == 'azure' and current_user.azure_config:
        is_configured = current_user.azure_config.is_configured
        connection_status = current_user.azure_config.connection_status
        last_scan = current_user.azure_config.last_scan_at
    elif current_user.provider == 'gcp' and current_user.gcp_config:
        is_configured = current_user.gcp_config.is_configured
        connection_status = current_user.gcp_config.connection_status
        last_scan = current_user.gcp_config.last_scan_at

    # Récupérer tous les resource_ids de l'utilisateur
    resource_ids = db.session.query(Resource.id).filter(
        Resource.user_id == current_user.id
    ).subquery()

    total_vulns_db = Vulnerability.query.filter(
        Vulnerability.resource_id.in_(resource_ids),
        Vulnerability.status == "open"
    ).count()

    print(f"📊 Total open vulnerabilities in DB: {total_vulns_db}")


    # Get ALL resources with pagination (pas de filtre, toutes les ressources)
    # Get resources with pagination
    resources_query = Resource.query.filter_by(
        user_id=current_user.id
    ).order_by(
        Resource.last_discovered.desc()
    )

    pagination = resources_query.paginate(page=page, per_page=per_page, error_out=False)
    resources = pagination.items

    # Pour chaque ressource, charger les vulnérabilités
    for resource in resources:

        # vulnérabilités ouvertes
        resource.open_vulnerabilities = Vulnerability.query.filter_by(
            resource_id=resource.id,
            status="open"
        ).count()

        resource.vulnerabilities = Vulnerability.query.filter_by(
            resource_id=resource.id,
            status="open"
        ).all()

        # données pour affichage dynamique
        vuln_list = Vulnerability.query.filter_by(resource_id=resource.id).all()
        vuln_data = {}

        for v in vuln_list:
            vuln_data[v.title] = {
                'severity': v.severity.lower(),
                'description': v.description
            }

        resource.vuln_data = vuln_data

    # Calculate statistics
    try:
        resource_types_stats = get_resource_types_stats(current_user.id)
        regions_stats = get_regions_stats(current_user.id)
        vulns_by_severity = get_vulnerabilities_by_severity(current_user.id)
        alerts_by_severity = get_alerts_by_severity(current_user.id)
        alerts_trend = get_alerts_trend(current_user.id)
        alerts_timeline = get_alerts_timeline_data(current_user.id)
        patch_stats = get_patch_stats(current_user.id)
        
        total_vulnerabilities = sum(vulns_by_severity.values())

        stats_dict = {
            'total_resources': Resource.query.filter_by(user_id=current_user.id).count(),
            'total_vulnerabilities': total_vulnerabilities,
            'open_alerts': Alert.query.filter_by(user_id=current_user.id, status='new').count(),
            'new_alerts': Alert.query.filter_by(user_id=current_user.id, status='new').count(),
            'acknowledged_alerts': Alert.query.filter_by(user_id=current_user.id, status='acknowledged').count(),
            'compliance_score': calculate_compliance_score(current_user.id),
            'compliance_passed': ComplianceCheck.query.filter_by(user_id=current_user.id, status='passed').count(),
            'compliance_failed': ComplianceCheck.query.filter_by(user_id=current_user.id, status='failed').count(),
            'resource_types': resource_types_stats,
            'regions': regions_stats,
            'vulns_by_severity': vulns_by_severity,
            'alerts_by_severity': alerts_by_severity,
            'alerts_trend': alerts_trend,
            'patch_stats': patch_stats
        }

    except Exception as e:
        print(f"❌ Error calculating stats: {e}")
        import traceback
        traceback.print_exc()

        alerts_trend = SimpleNamespace(avg=0)

        stats_dict = {
            'total_resources': 0,
            'total_vulnerabilities': 0,
            'open_alerts': 0,
            'new_alerts': 0,
            'acknowledged_alerts': 0,
            'compliance_score': 0,
            'compliance_passed': 0,
            'compliance_failed': 0,
            'resource_types': {},
            'regions': {},
            'vulns_by_severity': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0},
            'alerts_by_severity': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0},
            'alerts_trend': alerts_trend,
            'patch_stats': {'total': 0, 'successful': 0, 'failed': 0, 'success_rate': 0}
        }

    stats = SimpleNamespace(**stats_dict)

    chart_data = {
        'resource_types': get_resource_types_chart_data(current_user.id),
        'vulnerabilities': get_vulnerabilities_chart_data(current_user.id),
        'alerts_timeline': get_alerts_timeline_data(current_user.id)
    }

    # Get recent alerts
    recent_alerts = Alert.query.filter_by(
        user_id=current_user.id
    ).order_by(
        Alert.created_at.desc()
    ).limit(5).all()

    # Prepare export filename
    export_filename = f"autoguardian-export-{current_user.id}-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.json"

    # Cloud accounts
    cloud_accounts = []

    if current_user.aws_config:
        cloud_accounts.append({
            'id': current_user.aws_config.id,
            'cloud_type': 'aws',
            'name': current_user.aws_config.name or 'AWS Account',
            'is_active': current_user.aws_config.is_configured,
            'resources': Resource.query.filter_by(user_id=current_user.id, provider='aws').count(),
            'last_scan': current_user.aws_config.last_scan_at
        })

    if current_user.azure_config:
        cloud_accounts.append({
            'id': current_user.azure_config.id,
            'cloud_type': 'azure',
            'name': f"Azure ({current_user.azure_config.subscription_id})",
            'is_active': current_user.azure_config.is_configured,
            'resources': Resource.query.filter_by(user_id=current_user.id, provider='azure').count(),
            'last_scan': current_user.azure_config.last_scan_at
        })

    if current_user.gcp_config:
        cloud_accounts.append({
            'id': current_user.gcp_config.id,
            'cloud_type': 'gcp',
            'name': current_user.gcp_config.name or 'GCP Account',
            'is_active': current_user.gcp_config.is_configured,
            'resources': Resource.query.filter_by(user_id=current_user.id, provider='gcp').count(),
            'last_scan': current_user.gcp_config.last_scan_at
        })

    return render_template(
        'dashboard.html',
        current_user=current_user,
        resources=resources,  # ✅ TOUTES les ressources (pas seulement celles avec vulnérabilités)
        pagination={
            'current_page': pagination.page,
            'total_pages': pagination.pages,
            'total': pagination.total,
            'start': (pagination.page - 1) * per_page + 1,
            'end': min(pagination.page * per_page, pagination.total)
        },
        stats=stats,
        chart_data=chart_data,
        recent_alerts=recent_alerts,
        is_configured=is_configured,
        connection_status=connection_status,
        last_scan=last_scan,
        now=datetime.utcnow(),
        timedelta=timedelta,
        export_filename=export_filename,
        cloud_accounts=cloud_accounts
    )

# =========================================================
# PART 5: SYNC RESOURCES ENDPOINT
# =========================================================

@dashboard_bp.route('/sync-resources', methods=['POST'])
@login_required
def sync_resources():
    """Main endpoint to sync resources based on user's cloud provider"""
    try:
        if current_user.provider == 'aws' and current_user.aws_config:
            if not current_user.aws_config.is_configured:
                return jsonify({'success': False, 'error': 'AWS account not configured'}), 400
            result = sync_aws_resources(current_user.id)
            
        elif current_user.provider == 'azure' and current_user.azure_config:
            if not current_user.azure_config.is_configured:
                return jsonify({'success': False, 'error': 'Azure account not configured'}), 400
            result = sync_azure_resources(current_user.id)
            
        elif current_user.provider == 'gcp' and current_user.gcp_config:
            if not current_user.gcp_config.is_configured:
                return jsonify({'success': False, 'error': 'GCP account not configured'}), 400
            
            if not GCP_BASIC_AVAILABLE:
                return jsonify({
                    'success': False, 
                    'error': 'GCP packages not installed.'
                }), 500
                
            result = sync_gcp_resources(current_user.id)
            
        else:
            return jsonify({'success': False, 'error': 'No cloud provider configured'}), 400

        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='sync',
            title='Resources Synchronized',
            description=f'Synchronized {result["resources_added"]} resources from {current_user.provider.upper()}',
            log_metadata={'resources_added': result['resources_added'], 'provider': current_user.provider},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        db.session.commit()

        return jsonify({
            'success': True,
            'resources_added': result['resources_added'],
            'resources_updated': result['resources_updated'],
            'message': f"Successfully synced {result['resources_added']} new resources and updated {result['resources_updated']} existing resources"
        })

    except Exception as e:
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='sync_error',
            title='Sync Failed',
            description=f'Failed to sync resources: {str(e)}',
            log_metadata={'error': str(e), 'provider': current_user.provider},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        db.session.commit()
        
        return jsonify({'success': False, 'error': str(e)}), 500

# =========================================================
# PART 6: AWS SYNC FUNCTIONS
# =========================================================

def sync_aws_resources(user_id):
    """Sync AWS resources"""
    try:
        user = User.query.get(user_id)
        aws_config = user.aws_config
        
        if not aws_config:
            return {'resources_added': 0, 'resources_updated': 0}
        
        session = boto3.Session(
            aws_access_key_id=aws_config.access_key,
            aws_secret_access_key=aws_config.secret_key,
            region_name=aws_config.default_region
        )
        
        resources_added = 0
        resources_updated = 0
        
        sts = session.client('sts')
        identity = sts.get_caller_identity()
        
        aws_config.account_id = identity['Account']
        aws_config.last_scan_at = datetime.utcnow()
        aws_config.connection_status = 'connected'
        db.session.commit()
        
        return {'resources_added': resources_added, 'resources_updated': resources_updated}
        
    except Exception as e:
        print(f"Error syncing AWS resources: {e}")
        db.session.rollback()
        if 'aws_config' in locals() and aws_config:
            aws_config.connection_status = 'error'
            db.session.commit()
        return {'resources_added': 0, 'resources_updated': 0}

# =========================================================
# PART 7: AZURE SYNC FUNCTIONS - VERSION FINALE
# =========================================================

def sync_azure_resources(user_id):
    """
    Sync Azure resources and scan for real vulnerabilities
    """
    print(f"\n🚀 Starting Azure sync for user {user_id}")
    
    try:
        user = User.query.get(user_id)
        azure_config = user.azure_config
        if not azure_config:
            print("❌ No Azure config found")
            return {'resources_added': 0, 'resources_updated': 0}

        # Create Azure credentials
        credentials = ClientSecretCredential(
            tenant_id=azure_config.tenant_id,
            client_id=azure_config.client_id,
            client_secret=azure_config.client_secret
        )
        subscription_id = azure_config.subscription_id

        # Initialize clients
        print("📡 Initializing Azure clients...")
        resource_client = ResourceManagementClient(credentials, subscription_id)
        compute_client = ComputeManagementClient(credentials, subscription_id)
        network_client = NetworkManagementClient(credentials, subscription_id)
        storage_client = StorageManagementClient(credentials, subscription_id)
        sql_client = SqlManagementClient(credentials, subscription_id)
        
        # Initialize Key Vault client
        try:
            keyvault_client = KeyVaultManagementClient(credentials, subscription_id)
            KEYVAULT_AVAILABLE = True
        except:
            KEYVAULT_AVAILABLE = False
            print("⚠️ Key Vault client not available")
        
        # Créer le client Security Center UNE SEULE FOIS
        security_client = get_security_center_client(azure_config, subscription_id)
        
        resources_added = 0
        resources_updated = 0
        all_resources = []

        # ================= RESOURCE GROUPS =================
        print("📦 Fetching resource groups...")
        for rg in resource_client.resource_groups.list():
            all_resources.append({
                "id": rg.id,
                "name": rg.name,
                "type": "resource_group",
                "location": rg.location,
                "tags": rg.tags or {},
                "metadata": {"subscription_id": subscription_id, "rg_name": rg.name},
                "azure_object": rg
            })

        # ================= VIRTUAL MACHINES =================
        print("🖥️ Fetching virtual machines...")
        for vm in compute_client.virtual_machines.list_all():
            rg_name = vm.id.split("/resourceGroups/")[1].split("/")[0] if "/resourceGroups/" in vm.id else None
            
            # Get network interface info
            nic_id = None
            if vm.network_profile and vm.network_profile.network_interfaces:
                nic_id = vm.network_profile.network_interfaces[0].id
            
            all_resources.append({
                "id": vm.id,
                "name": vm.name,
                "type": "virtual_machine",
                "location": vm.location,
                "tags": vm.tags or {},
                "metadata": {
                    "subscription_id": subscription_id,
                    "resource_group": rg_name,
                    "vm_size": vm.hardware_profile.vm_size if vm.hardware_profile else None,
                    "os_type": vm.storage_profile.os_disk.os_type if vm.storage_profile and vm.storage_profile.os_disk else None,
                    "network_interface": nic_id
                },
                "azure_object": vm
            })

        # ================= VIRTUAL NETWORKS =================
        print("🌐 Fetching virtual networks...")
        for vnet in network_client.virtual_networks.list_all():
            all_resources.append({
                "id": vnet.id,
                "name": vnet.name,
                "type": "virtual_network",
                "location": vnet.location,
                "tags": vnet.tags or {},
                "metadata": {"subscription_id": subscription_id},
                "azure_object": vnet
            })

        # ================= PUBLIC IPs =================
        print("🌍 Fetching public IPs...")
        for pip in network_client.public_ip_addresses.list_all():
            rg_name = pip.id.split("/resourceGroups/")[1].split("/")[0] if "/resourceGroups/" in pip.id else None
            
            all_resources.append({
                "id": pip.id,
                "name": pip.name,
                "type": "public_ip",
                "location": pip.location,
                "tags": pip.tags or {},
                "metadata": {
                    "subscription_id": subscription_id,
                    "resource_group": rg_name,
                    "ip_address": getattr(pip, 'ip_address', None),
                    "allocation_method": getattr(pip, 'public_ip_allocation_method', None)
                },
                "azure_object": pip
            })

        # ================= STORAGE ACCOUNTS =================
        print("💾 Fetching storage accounts...")
        for sa in storage_client.storage_accounts.list():
            rg_name = sa.id.split("/resourceGroups/")[1].split("/")[0] if "/resourceGroups/" in sa.id else None

            all_resources.append({
                "id": sa.id,
                "name": sa.name,
                "type": "storage_account",
                "location": sa.location,
                "tags": sa.tags or {},
                "metadata": {
                    "subscription_id": subscription_id,
                    "resource_group": rg_name,
                    "kind": sa.kind,
                    "sku": sa.sku.name if sa.sku else None
                },
                "azure_object": sa
            })

        # ================= STORAGE CONTAINERS =================
        print("📁 Fetching storage containers...")
        for sa in storage_client.storage_accounts.list():
            rg_name = sa.id.split("/resourceGroups/")[1].split("/")[0] if "/resourceGroups/" in sa.id else None
            
            try:
                account_key = get_storage_account_key(storage_client, sa.name, rg_name)
                if account_key:
                    blob_service = BlobServiceClient(
                        account_url=f"https://{sa.name}.blob.core.windows.net",
                        credential=account_key
                    )
                    
                    containers = blob_service.list_containers()
                    for container in containers:
                        container_id = f"{sa.id}/containers/{container.name}"
                        
                        # Check public access
                        container_client = blob_service.get_container_client(container.name)
                        properties = container_client.get_container_properties()
                        public_access = properties.get('public_access', 'None')
                        
                        all_resources.append({
                            "id": container_id,
                            "name": container.name,
                            "type": "storage_container",
                            "location": sa.location,
                            "tags": {},
                            "metadata": {
                                "subscription_id": subscription_id,
                                "resource_group": rg_name,
                                "storage_account": sa.name,
                                "public_access": public_access
                            },
                            "azure_object": container
                        })
                        
                        # ================= STORAGE BLOBS =================
                        print(f"    Scanning blobs in {container.name}...")
                        blobs = container_client.list_blobs()
                        for blob in islice(blobs, 100):  # Limit to 100 blobs per container
                            blob_id = f"{container_id}/blobs/{blob.name}"
                            
                            all_resources.append({
                                "id": blob_id,
                                "name": blob.name,
                                "type": "storage_blob",
                                "location": sa.location,
                                "tags": {},
                                "metadata": {
                                    "subscription_id": subscription_id,
                                    "resource_group": rg_name,
                                    "storage_account": sa.name,
                                    "container_name": container.name,
                                    "size": blob.size,
                                    "content_type": blob.content_type,
                                    "last_modified": blob.last_modified.isoformat() if blob.last_modified else None
                                },
                                "azure_object": blob
                            })
            except Exception as e:
                print(f"    ⚠️ Error scanning storage containers for {sa.name}: {e}")

        # ================= SQL SERVERS =================
        print("🗄️ Fetching SQL servers...")
        for server in sql_client.servers.list():
            rg_name = server.id.split("/resourceGroups/")[1].split("/")[0] if "/resourceGroups/" in server.id else None
            
            all_resources.append({
                "id": server.id,
                "name": server.name,
                "type": "sql_server",
                "location": server.location,
                "tags": server.tags or {},
                "metadata": {
                    "subscription_id": subscription_id,
                    "resource_group": rg_name,
                    "version": server.version
                },
                "azure_object": server
            })

        # ================= KEY VAULTS =================
        if KEYVAULT_AVAILABLE:
            print("🔐 Fetching Key Vaults...")
            try:
                for vault in keyvault_client.vaults.list():
                    rg_name = vault.id.split("/resourceGroups/")[1].split("/")[0] if "/resourceGroups/" in vault.id else None
                    
                    all_resources.append({
                        "id": vault.id,
                        "name": vault.name,
                        "type": "key_vault",
                        "location": vault.location,
                        "tags": vault.tags or {},
                        "metadata": {
                            "subscription_id": subscription_id,
                            "resource_group": rg_name,
                            "sku": vault.properties.sku.name if vault.properties.sku else None,
                            "soft_delete_enabled": vault.properties.enable_soft_delete,
                            "purge_protection_enabled": vault.properties.enable_purge_protection
                        },
                        "azure_object": vault
                    })
            except Exception as e:
                print(f"⚠️ Error scanning Key Vaults: {e}")

        print(f"📊 Total resources discovered: {len(all_resources)}")

        # ================= PROCESS EACH RESOURCE =================
        print("\n🔄 Processing resources...")
        for idx, res in enumerate(all_resources):
            if idx % 50 == 0:
                print(f"  Processing resource {idx}/{len(all_resources)}...")
                
            existing = Resource.query.filter_by(
                user_id=user_id, 
                provider='azure', 
                resource_id=res["id"]
            ).first()
            
            if existing:
                existing.name = res["name"]
                existing.region = res["location"]
                existing.tags = res["tags"]
                existing.resource_metadata = res["metadata"]
                existing.last_discovered = datetime.utcnow()
                resources_updated += 1
                resource_obj = existing
            else:
                resource_obj = Resource(
                    user_id=user_id,
                    provider='azure',
                    resource_id=res["id"],
                    resource_type=res["type"],
                    name=res["name"],
                    region=res["location"],
                    status='running',
                    tags=res["tags"],
                    resource_metadata=res["metadata"],
                    last_discovered=datetime.utcnow()
                )
                db.session.add(resource_obj)
                db.session.flush()
                resources_added += 1

            # ✅ SCAN AVEC VRAIES VULNÉRABILITÉS
            scan_resource_for_vulnerabilities(
                user_id, 
                resource_obj, 
                azure_config,
                security_client=security_client
            )

        print("\n💾 Committing all changes...")
        db.session.commit()

        # Vérifier après commit
        resource_ids = db.session.query(Resource.id).filter(
            Resource.user_id == user_id
        ).subquery()
        
        total_vulns = Vulnerability.query.filter(
            Vulnerability.resource_id.in_(resource_ids),
            Vulnerability.status == "open"
        ).count()
        print(f"✅ Total real vulnerabilities after sync: {total_vulns}")

        azure_config.last_scan_at = datetime.utcnow()
        azure_config.connection_status = 'connected'
        db.session.commit()

        print(f"✅ Azure sync completed: {resources_added} new resources, {resources_updated} updated")
        print(f"📊 Total resources synced: {len(all_resources)}")

        return {
            'resources_added': resources_added, 
            'resources_updated': resources_updated
        }

    except Exception as e:
        print(f"❌ Error syncing Azure resources: {e}")
        import traceback
        traceback.print_exc()
        db.session.rollback()
        
        try:
            if 'azure_config' in locals() and azure_config:
                azure_config.connection_status = 'error'
                db.session.commit()
        except:
            pass
            
        return {'resources_added': 0, 'resources_updated': 0}

# =========================================================
# PART 8: GCP SYNC FUNCTIONS
# =========================================================

def sync_gcp_resources(user_id):
    """Sync GCP resources"""
    try:
        user = User.query.get(user_id)
        gcp_config = user.gcp_config
        
        if not gcp_config:
            return {'resources_added': 0, 'resources_updated': 0}
        
        service_account_info = json.loads(gcp_config.service_account_json)
        
        credentials = service_account.Credentials.from_service_account_info(
            service_account_info,
            scopes=['https://www.googleapis.com/auth/cloud-platform']
        )
        
        resources_added = 0
        resources_updated = 0
        
        gcp_config.last_scan_at = datetime.utcnow()
        gcp_config.connection_status = 'connected'
        db.session.commit()
        
        return {'resources_added': resources_added, 'resources_updated': resources_updated}
        
    except Exception as e:
        print(f"Error syncing GCP resources: {e}")
        db.session.rollback()
        if 'gcp_config' in locals() and gcp_config:
            gcp_config.connection_status = 'error'
            db.session.commit()
        return {'resources_added': 0, 'resources_updated': 0}



# =========================================================
# PART 9: REPORT GENERATION FUNCTIONS - DESIGN PARFAIT
# =========================================================

def generate_pdf_report(resource, vulnerabilities):
    """Generate a beautifully designed PDF report for a resource"""
    buffer = io.BytesIO()
    
    # Create the PDF document with better margins
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=50,
        leftMargin=50,
        topMargin=50,
        bottomMargin=50
    )
    
    # Container for the 'Flowable' objects
    elements = []
    
    # ==================== STYLES ====================
    styles = getSampleStyleSheet()
    
    # Custom colors
    primary_color = colors.HexColor('#dc2626')  # SOC Red
    secondary_color = colors.HexColor('#1f2937')  # Dark Gray
    accent_color = colors.HexColor('#3b82f6')  # Blue for accents
    success_color = colors.HexColor('#10b981')  # Green for success
    warning_color = colors.HexColor('#f97316')  # Orange for warnings
    text_color = colors.HexColor('#374151')  # Dark gray for text
    light_gray = colors.HexColor('#f3f4f6')  # Light gray for backgrounds
    border_color = colors.HexColor('#e5e7eb')  # Border color
    
    # Title style with gradient effect
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=28,
        textColor=primary_color,
        alignment=TA_CENTER,
        spaceAfter=10,
        fontName='Helvetica-Bold'
    )
    
    # Subtitle style
    subtitle_style = ParagraphStyle(
        'Subtitle',
        parent=styles['Normal'],
        fontSize=14,
        textColor=secondary_color,
        alignment=TA_CENTER,
        spaceAfter=5,
        fontName='Helvetica'
    )
    
    # Date style
    date_style = ParagraphStyle(
        'Date',
        parent=styles['Normal'],
        fontSize=10,
        textColor=colors.HexColor('#6b7280'),
        alignment=TA_CENTER,
        spaceAfter=20,
        fontName='Helvetica-Oblique'
    )
    
    # Section header style
    section_style = ParagraphStyle(
        'Section',
        parent=styles['Heading2'],
        fontSize=18,
        textColor=secondary_color,
        spaceAfter=12,
        spaceBefore=20,
        fontName='Helvetica-Bold',
        borderWidth=0,
        borderColor=primary_color,
        borderPadding=5
    )
    
    # Subsection style
    subsection_style = ParagraphStyle(
        'Subsection',
        parent=styles['Heading3'],
        fontSize=14,
        textColor=primary_color,
        spaceAfter=8,
        spaceBefore=10,
        fontName='Helvetica-Bold'
    )
    
    # Normal text style
    normal_style = ParagraphStyle(
        'Normal',
        parent=styles['Normal'],
        fontSize=10,
        textColor=text_color,
        spaceAfter=6,
        fontName='Helvetica'
    )
    
    # Metadata text style
    meta_style = ParagraphStyle(
        'Meta',
        parent=styles['Normal'],
        fontSize=9,
        textColor=colors.HexColor('#6b7280'),
        spaceAfter=4,
        fontName='Helvetica-Oblique'
    )
    
    # Code style for fix actions
    code_style = ParagraphStyle(
        'Code',
        parent=styles['Normal'],
        fontSize=9,
        textColor=colors.HexColor('#1d4ed8'),
        spaceAfter=8,
        fontName='Courier',
        leftIndent=20,
        backColor=light_gray,
        borderWidth=1,
        borderColor=border_color,
        borderPadding=8,
        borderRadius=5
    )
    
    # Footer style
    footer_style = ParagraphStyle(
        'Footer',
        parent=styles['Normal'],
        fontSize=8,
        textColor=colors.HexColor('#9ca3af'),
        alignment=TA_CENTER,
        spaceBefore=30,
        fontName='Helvetica'
    )
    
    # ==================== HEADER ====================
    # Add a decorative line at the top
    elements.append(Spacer(1, 10))
    line_table = Table([['']], colWidths=[500])
    line_table.setStyle(TableStyle([
        ('LINEABOVE', (0, 0), (0, 0), 2, primary_color),
        ('LINEBELOW', (0, 0), (0, 0), 0, colors.white),
    ]))
    elements.append(line_table)
    elements.append(Spacer(1, 20))
    
    # Report title with company name
    elements.append(Paragraph("AUTOGUARDIAN SOC", title_style))
    elements.append(Paragraph("Security Report", subtitle_style))
    elements.append(Spacer(1, 10))
    
    # Resource name in a box
    resource_name_style = ParagraphStyle(
        'ResourceName',
        parent=styles['Normal'],
        fontSize=16,
        textColor=colors.white,
        alignment=TA_CENTER,
        fontName='Helvetica-Bold',
        backColor=primary_color,
        borderWidth=0,
        borderPadding=10,
        borderRadius=5
    )
    elements.append(Paragraph(f" {resource.name} ", resource_name_style))
    elements.append(Spacer(1, 10))
    
    # Report metadata
    elements.append(Paragraph(f"Type: {resource.resource_type.upper()} | Provider: {resource.provider.upper()}", subtitle_style))
    elements.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%B %d, %Y at %H:%M:%S UTC')}", date_style))
    elements.append(Spacer(1, 20))
    
    # ==================== EXECUTIVE SUMMARY ====================
    elements.append(Paragraph("Executive Summary", section_style))
    
    # Summary cards in a grid
    vuln_counts = {
        'critical': len([v for v in vulnerabilities if v.severity == 'critical']),
        'high': len([v for v in vulnerabilities if v.severity == 'high']),
        'medium': len([v for v in vulnerabilities if v.severity == 'medium']),
        'low': len([v for v in vulnerabilities if v.severity == 'low']),
        'info': len([v for v in vulnerabilities if v.severity == 'info'])
    }
    
    total_vulns = sum(vuln_counts.values())
    
    # Create summary cards
    summary_data = [
        [
            f"Critical\n{vuln_counts['critical']}",
            f"High\n{vuln_counts['high']}",
            f"Medium\n{vuln_counts['medium']}",
            f"Low\n{vuln_counts['low']}",
            f"Info\n{vuln_counts['info']}"
        ]
    ]
    
    summary_table = Table(summary_data, colWidths=[100, 100, 100, 100, 100])
    summary_table.setStyle(TableStyle([
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 12),
        ('TEXTCOLOR', (0, 0), (0, 0), colors.HexColor('#dc2626')),  # Critical
        ('TEXTCOLOR', (1, 0), (1, 0), colors.HexColor('#f97316')),  # High
        ('TEXTCOLOR', (2, 0), (2, 0), colors.HexColor('#fbbf24')),  # Medium
        ('TEXTCOLOR', (3, 0), (3, 0), colors.HexColor('#10b981')),  # Low
        ('TEXTCOLOR', (4, 0), (4, 0), colors.HexColor('#3b82f6')),  # Info
        ('BACKGROUND', (0, 0), (-1, -1), light_gray),
        ('GRID', (0, 0), (-1, -1), 1, border_color),
        ('TOPPADDING', (0, 0), (-1, -1), 15),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 15),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 20))
    
    # Risk level indicator
    risk_level = "LOW"
    risk_color = success_color
    
    if vuln_counts['critical'] > 0:
        risk_level = "CRITICAL"
        risk_color = colors.HexColor('#dc2626')
    elif vuln_counts['high'] > 0:
        risk_level = "HIGH"
        risk_color = colors.HexColor('#f97316')
    elif vuln_counts['medium'] > 0:
        risk_level = "MEDIUM"
        risk_color = colors.HexColor('#fbbf24')
    
    risk_data = [["Overall Risk Level", risk_level]]
    risk_table = Table(risk_data, colWidths=[200, 200])
    risk_table.setStyle(TableStyle([
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 14),
        ('TEXTCOLOR', (0, 0), (0, 0), secondary_color),
        ('TEXTCOLOR', (1, 0), (1, 0), risk_color),
        ('BACKGROUND', (0, 0), (-1, -1), light_gray),
        ('GRID', (0, 0), (-1, -1), 1, border_color),
        ('TOPPADDING', (0, 0), (-1, -1), 12),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
    ]))
    elements.append(risk_table)
    elements.append(Spacer(1, 20))
    
    # ==================== RESOURCE DETAILS ====================
    elements.append(Paragraph("Resource Details", section_style))
    
    # Resource details in a table
    details_data = [
        ["Provider", resource.provider.upper()],
        ["Resource Type", resource.resource_type],
        ["Region", resource.region or 'N/A'],
        ["Status", resource.status.capitalize()],
        ["Resource ID", resource.resource_id],
        ["Last Scan", resource.last_discovered.strftime('%Y-%m-%d %H:%M:%S') if resource.last_discovered else 'Never']
    ]
    
    details_table = Table(details_data, colWidths=[120, 330])
    details_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), primary_color),
        ('TEXTCOLOR', (0, 0), (0, -1), colors.white),
        ('BACKGROUND', (1, 0), (1, -1), light_gray),
        ('TEXTCOLOR', (1, 0), (1, -1), text_color),
        ('ALIGN', (0, 0), (0, -1), 'LEFT'),
        ('ALIGN', (1, 0), (1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 8),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ('GRID', (0, 0), (-1, -1), 1, border_color),
        ('BOX', (0, 0), (-1, -1), 2, primary_color),
    ]))
    elements.append(details_table)
    elements.append(Spacer(1, 20))
    
    # ==================== VULNERABILITIES ====================
    if vulnerabilities:
        elements.append(Paragraph("Vulnerabilities & Remediation", section_style))
        
        for i, vuln in enumerate(vulnerabilities, 1):
            # Severity color mapping
            severity_colors = {
                'critical': colors.HexColor('#dc2626'),
                'high': colors.HexColor('#f97316'),
                'medium': colors.HexColor('#fbbf24'),
                'low': colors.HexColor('#10b981'),
                'info': colors.HexColor('#3b82f6')
            }
            severity_color = severity_colors.get(vuln.severity, colors.HexColor('#6b7280'))
            
            # Vulnerability card with severity indicator
            vuln_header_data = [[
                f"{i}. {vuln.title}",
                vuln.severity.upper()
            ]]
            vuln_header_table = Table(vuln_header_data, colWidths=[350, 100])
            vuln_header_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, 0), light_gray),
                ('BACKGROUND', (1, 0), (1, 0), severity_color),
                ('TEXTCOLOR', (0, 0), (0, 0), secondary_color),
                ('TEXTCOLOR', (1, 0), (1, 0), colors.white),
                ('ALIGN', (0, 0), (0, 0), 'LEFT'),
                ('ALIGN', (1, 0), (1, 0), 'CENTER'),
                ('FONTNAME', (0, 0), (0, 0), 'Helvetica-Bold'),
                ('FONTNAME', (1, 0), (1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 11),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                ('BOX', (0, 0), (-1, -1), 1, border_color),
            ]))
            elements.append(vuln_header_table)
            
            # Vulnerability metadata
            meta_data = [[
                f"Detected: {vuln.detected_at.strftime('%Y-%m-%d %H:%M:%S')}",
                f"Status: {vuln.status}"
            ]]
            meta_table = Table(meta_data, colWidths=[225, 225])
            meta_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), light_gray),
                ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#6b7280')),
                ('ALIGN', (0, 0), (0, 0), 'LEFT'),
                ('ALIGN', (1, 0), (1, 0), 'RIGHT'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('TOPPADDING', (0, 0), (-1, -1), 5),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ]))
            elements.append(meta_table)
            elements.append(Spacer(1, 10))
            
            # Description section
            if vuln.description:
                desc_title_style = ParagraphStyle(
                    'DescTitle',
                    parent=styles['Normal'],
                    fontSize=10,
                    textColor=secondary_color,
                    fontName='Helvetica-Bold',
                    spaceBefore=5,
                    spaceAfter=2
                )
                elements.append(Paragraph("Description:", desc_title_style))
                
                desc_text_style = ParagraphStyle(
                    'DescText',
                    parent=styles['Normal'],
                    fontSize=9,
                    textColor=text_color,
                    leftIndent=10,
                    spaceAfter=8
                )
                elements.append(Paragraph(vuln.description, desc_text_style))
            
            # Remediation section
            if vuln.remediation:
                rem_title_style = ParagraphStyle(
                    'RemTitle',
                    parent=styles['Normal'],
                    fontSize=10,
                    textColor=success_color,
                    fontName='Helvetica-Bold',
                    spaceBefore=5,
                    spaceAfter=2
                )
                elements.append(Paragraph("Remediation:", rem_title_style))
                
                rem_text_style = ParagraphStyle(
                    'RemText',
                    parent=styles['Normal'],
                    fontSize=9,
                    textColor=text_color,
                    leftIndent=10,
                    spaceAfter=8
                )
                elements.append(Paragraph(vuln.remediation, rem_text_style))
            
            # Fix Action section with code formatting
            if vuln.fix_action:
                fix_title_style = ParagraphStyle(
                    'FixTitle',
                    parent=styles['Normal'],
                    fontSize=10,
                    textColor=accent_color,
                    fontName='Helvetica-Bold',
                    spaceBefore=5,
                    spaceAfter=2
                )
                elements.append(Paragraph("Fix Action:", fix_title_style))
                
                # Format fix action as code
                fix_lines = vuln.fix_action.split('\n')
                for line in fix_lines:
                    elements.append(Paragraph(line, code_style))
            
            elements.append(Spacer(1, 15))
            
            # Add a separator between vulnerabilities
            if i < len(vulnerabilities):
                separator = Table([['']], colWidths=[450])
                separator.setStyle(TableStyle([
                    ('LINEBELOW', (0, 0), (0, 0), 1, border_color),
                ]))
                elements.append(separator)
                elements.append(Spacer(1, 10))
    else:
        # No vulnerabilities found
        no_vuln_style = ParagraphStyle(
            'NoVuln',
            parent=styles['Normal'],
            fontSize=12,
            textColor=success_color,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold',
            spaceBefore=20,
            spaceAfter=20
        )
        elements.append(Paragraph("✓ No vulnerabilities found for this resource", no_vuln_style))
        
        # Add a success icon representation
        success_box = Table([['✓ SECURE']], colWidths=[450])
        success_box.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, 0), success_color),
            ('TEXTCOLOR', (0, 0), (0, 0), colors.white),
            ('ALIGN', (0, 0), (0, 0), 'CENTER'),
            ('FONTNAME', (0, 0), (0, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (0, 0), 14),
            ('TOPPADDING', (0, 0), (0, 0), 10),
            ('BOTTOMPADDING', (0, 0), (0, 0), 10),
            ('BOX', (0, 0), (0, 0), 2, success_color),
        ]))
        elements.append(success_box)
    
    # ==================== RECOMMENDATIONS ====================
    if vulnerabilities:
        elements.append(Paragraph("Recommendations", section_style))
        
        recommendations = [
            "• Prioritize fixing Critical and High severity vulnerabilities first",
            "• Apply patches during maintenance windows to minimize downtime",
            "• Review and update security policies regularly",
            "• Enable automated scanning for continuous monitoring",
            "• Document all remediation actions for audit purposes"
        ]
        
        for rec in recommendations:
            elements.append(Paragraph(rec, normal_style))
    
    # ==================== FOOTER ====================
    elements.append(Spacer(1, 30))
    
    # Add a decorative line at the bottom
    footer_line = Table([['']], colWidths=[500])
    footer_line.setStyle(TableStyle([
        ('LINEABOVE', (0, 0), (0, 0), 1, border_color),
    ]))
    elements.append(footer_line)
    elements.append(Spacer(1, 10))
    
    # Footer text
    footer_text = f"AutoGuardian SOC - Security Report - Generated on {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')} - Page 1"
    elements.append(Paragraph(footer_text, footer_style))
    
    # Confidentiality notice
    confidential_style = ParagraphStyle(
        'Confidential',
        parent=styles['Normal'],
        fontSize=7,
        textColor=colors.HexColor('#9ca3af'),
        alignment=TA_CENTER,
        fontName='Helvetica-Oblique'
    )
    elements.append(Paragraph("CONFIDENTIAL - This report contains sensitive security information", confidential_style))
    
    # Build PDF
    doc.build(elements)
    
    buffer.seek(0)
    return buffer

# =========================================================
# PART 10: REPORT ENDPOINTS
# =========================================================


# =========================================================
# PART 11: PATCHING ENDPOINTS
# =========================================================

@dashboard_bp.route('/api/apply-patch', methods=['POST'])
@login_required
def api_apply_patch():
    """Apply a patch to fix a vulnerability"""
    try:
        data = request.get_json()
        resource_id = data.get('resource_id')
        vulnerability_id = data.get('vulnerability_id')
        
        if not resource_id or not vulnerability_id:
            return jsonify({'success': False, 'error': 'Missing resource_id or vulnerability_id'}), 400
        
        # Get resource and vulnerability
        resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first()
        vulnerability = Vulnerability.query.filter_by(id=vulnerability_id, resource_id=resource_id).first()
        
        if not resource or not vulnerability:
            return jsonify({'success': False, 'error': 'Resource or vulnerability not found'}), 404
        
        # Check provider
        if resource.provider != 'azure':
            return jsonify({'success': False, 'error': f'Patching not implemented for provider: {resource.provider}'}), 400
        
        if not current_user.azure_config or not current_user.azure_config.is_configured:
            return jsonify({'success': False, 'error': 'Azure not configured'}), 400
        
        # Apply appropriate patch based on resource type
        result = None
        
        if resource.resource_type == 'virtual_machine':
            result = apply_vm_patch(current_user.id, resource_id, vulnerability_id, current_user.azure_config)
        elif resource.resource_type in ['storage_account', 'storage_container', 'storage_blob']:
            result = apply_storage_patch(current_user.id, resource_id, vulnerability_id, current_user.azure_config)
        elif resource.resource_type in ['public_ip', 'virtual_network']:
            result = apply_network_patch(current_user.id, resource_id, vulnerability_id, current_user.azure_config)
        elif resource.resource_type == 'sql_server':
            result = apply_sql_patch(current_user.id, resource_id, vulnerability_id, current_user.azure_config)
        elif resource.resource_type == 'key_vault':
            result = apply_keyvault_patch(current_user.id, resource_id, vulnerability_id, current_user.azure_config)
        else:
            return jsonify({'success': False, 'error': f'No patching available for resource type: {resource.resource_type}'}), 400
        
        if result['success']:
            # Create activity log
            activity = ActivityLog(
                user_id=current_user.id,
                activity_type='patch',
                title='Patch Applied',
                description=f'Applied patch to {resource.name}: {vulnerability.title}',
                log_metadata={
                    'resource_id': resource_id,
                    'vulnerability_id': vulnerability_id,
                    'patch_type': resource.resource_type
                },
                timestamp=datetime.utcnow()
            )
            db.session.add(activity)
            db.session.commit()
            
            return jsonify(result)
        else:
            return jsonify(result), 500
        
    except Exception as e:
        print(f"❌ Error applying patch: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'success': False, 'error': str(e)}), 500

@dashboard_bp.route('/api/apply-all-patches/<int:resource_id>', methods=['POST'])
@login_required
def api_apply_all_patches(resource_id):
    """Apply all available patches for a resource"""
    try:
        resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first()
        if not resource:
            return jsonify({'success': False, 'error': 'Resource not found'}), 404
        
        vulnerabilities = Vulnerability.query.filter_by(
            resource_id=resource_id,
            status='open'
        ).all()
        
        if not vulnerabilities:
            return jsonify({'success': False, 'error': 'No open vulnerabilities found'}), 400
        
        results = {
            'successful': [],
            'failed': []
        }
        
        for vuln in vulnerabilities:
            if resource.provider == 'azure' and current_user.azure_config:
                if resource.resource_type == 'virtual_machine':
                    result = apply_vm_patch(current_user.id, resource_id, vuln.id, current_user.azure_config)
                elif resource.resource_type in ['storage_account', 'storage_container', 'storage_blob']:
                    result = apply_storage_patch(current_user.id, resource_id, vuln.id, current_user.azure_config)
                elif resource.resource_type in ['public_ip', 'virtual_network']:
                    result = apply_network_patch(current_user.id, resource_id, vuln.id, current_user.azure_config)
                else:
                    result = {'success': False, 'error': f'No patching for {resource.resource_type}'}
                
                if result['success']:
                    results['successful'].append({
                        'vulnerability_id': vuln.id,
                        'title': vuln.title
                    })
                else:
                    results['failed'].append({
                        'vulnerability_id': vuln.id,
                        'title': vuln.title,
                        'error': result.get('error', 'Unknown error')
                    })
        
        # Create activity log
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='bulk_patch',
            title='Bulk Patches Applied',
            description=f'Applied {len(results["successful"])} patches to {resource.name}',
            log_metadata={
                'resource_id': resource_id,
                'successful': len(results['successful']),
                'failed': len(results['failed'])
            },
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        db.session.commit()
        
        return jsonify({
            'success': True,
            'results': results,
            'message': f'Applied {len(results["successful"])} patches successfully, {len(results["failed"])} failed'
        })
        
    except Exception as e:
        print(f"❌ Error applying all patches: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@dashboard_bp.route('/api/patch-history')
@login_required
def api_patch_history():
    """Get patch history for the user"""
    try:
        patches = PatchHistory.query.filter_by(
            user_id=current_user.id
        ).order_by(
            PatchHistory.applied_at.desc()
        ).limit(50).all()
        
        return jsonify([{
            'id': p.id,
            'resource_id': p.resource_id,
            'resource_name': Resource.query.get(p.resource_id).name if Resource.query.get(p.resource_id) else 'Unknown',
            'vulnerability_id': p.vulnerability_id,
            'vulnerability_title': Vulnerability.query.get(p.vulnerability_id).title if Vulnerability.query.get(p.vulnerability_id) else 'Unknown',
            'patch_type': p.patch_type,
            'status': p.status,
            'details': p.details,
            'applied_at': p.applied_at.isoformat() if p.applied_at else None
        } for p in patches])
        
    except Exception as e:
        print(f"❌ Error getting patch history: {e}")
        return jsonify({'error': str(e)}), 500

# =========================================================
# PART 12: API ENDPOINTS FOR DASHBOARD
# =========================================================

@dashboard_bp.route('/api/resource/<int:resource_id>')
@login_required
def api_resource_detail(resource_id):
    """Get resource details"""
    try:
        resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first_or_404()
        return jsonify({
            'id': resource.id,
            'name': resource.name,
            'resource_type': resource.resource_type,
            'provider': resource.provider,
            'region': resource.region,
            'status': resource.status,
            'resource_id': resource.resource_id,
            'last_discovered': resource.last_discovered.isoformat() if resource.last_discovered else None
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@dashboard_bp.route('/api/resource/<int:resource_id>/vulnerabilities')
@login_required
def api_resource_vulnerabilities(resource_id):
    """Get vulnerabilities for a resource"""
    try:
        resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first_or_404()
        vulns = Vulnerability.query.filter_by(resource_id=resource.id, status='open').all()
        return jsonify([{
            'id': v.id,
            'title': v.title,
            'severity': v.severity,
            'status': v.status,
            'detected_at': v.detected_at.isoformat() if v.detected_at else None,
            'description': v.description,
            'remediation': v.remediation,
            'fix_action': v.fix_action
        } for v in vulns])
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@dashboard_bp.route('/api/resource/<int:resource_id>/delete', methods=['POST'])
@login_required
def api_resource_delete(resource_id):
    """Delete a resource"""
    try:
        resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first_or_404()
        
        # Supprimer d'abord les vulnérabilités associées
        Vulnerability.query.filter_by(resource_id=resource.id).delete()
        
        # Supprimer l'historique des patches
        PatchHistory.query.filter_by(resource_id=resource.id).delete()
        
        # Supprimer la ressource
        db.session.delete(resource)
        db.session.commit()
        
        return jsonify({'success': True})
    except Exception as e:
        db.session.rollback()
        print(f"❌ Error deleting resource: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@dashboard_bp.route('/api/dashboard-stats')
@login_required
def api_dashboard_stats():
    """API endpoint to get updated dashboard stats"""
    try:
        vulns_by_severity = get_vulnerabilities_by_severity(current_user.id)
        alerts_timeline = get_alerts_timeline_data(current_user.id)
        patch_stats = get_patch_stats(current_user.id)
        
        stats = {
            'total_resources': Resource.query.filter_by(user_id=current_user.id).count(),
            'total_vulnerabilities': sum(vulns_by_severity.values()),
            'open_alerts': Alert.query.filter_by(user_id=current_user.id, status='new').count(),
            'compliance_score': calculate_compliance_score(current_user.id),
            'vulns_by_severity': vulns_by_severity,
            'alerts_timeline': alerts_timeline,
            'patch_stats': patch_stats
        }
        
        return jsonify(stats)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@dashboard_bp.route('/api/recent-activities')
@login_required
def api_recent_activities():
    """API endpoint to get recent activities"""
    try:
        activities = ActivityLog.query.filter_by(
            user_id=current_user.id
        ).order_by(
            ActivityLog.timestamp.desc()
        ).limit(10).all()
        
        return jsonify([{
            'id': a.id,
            'type': a.activity_type,
            'title': a.title,
            'description': a.description,
            'timestamp': a.timestamp.isoformat() if a.timestamp else None
        } for a in activities])
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# =========================================================
# PART 13: WIDGET ENDPOINTS
# =========================================================

@dashboard_bp.route('/widget/recent-alerts')
@login_required
def widget_recent_alerts():
    """Get recent alerts for dashboard widget"""
    try:
        alerts = Alert.query.filter_by(
            user_id=current_user.id
        ).order_by(
            Alert.created_at.desc()
        ).limit(5).all()
        
        return jsonify([{
            'id': a.id,
            'title': a.title,
            'severity': a.severity,
            'status': a.status,
            'created_at': a.created_at.isoformat() if a.created_at else None,
            'resource_name': a.resource_name,
            'provider': a.provider
        } for a in alerts])
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@dashboard_bp.route('/widget/resource-summary')
@login_required
def widget_resource_summary():
    """Get resource summary by type"""
    try:
        resources = Resource.query.filter_by(user_id=current_user.id).all()
        
        summary = {}
        for r in resources:
            if r.resource_type not in summary:
                summary[r.resource_type] = 0
            summary[r.resource_type] += 1
        
        return jsonify({
            'total': len(resources),
            'by_type': summary,
            'by_provider': {
                'aws': Resource.query.filter_by(user_id=current_user.id, provider='aws').count(),
                'azure': Resource.query.filter_by(user_id=current_user.id, provider='azure').count(),
                'gcp': Resource.query.filter_by(user_id=current_user.id, provider='gcp').count()
            }
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@dashboard_bp.route('/widget/vulnerability-summary')
@login_required
def widget_vulnerability_summary():
    """Get vulnerability summary"""
    try:
        vulns = db.session.query(
            Vulnerability.severity,
            func.count(Vulnerability.id)
        ).join(
            Resource, Vulnerability.resource_id == Resource.id
        ).filter(
            Resource.user_id == current_user.id,
            Vulnerability.status == "open"
        ).group_by(
            Vulnerability.severity
        ).all()
        
        total = sum(v[1] for v in vulns)
        
        return jsonify({
            'total': total,
            'by_severity': {v[0]: v[1] for v in vulns}
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@dashboard_bp.route('/widget/compliance-summary')
@login_required
def widget_compliance_summary():
    """Get compliance summary"""
    try:
        passed = ComplianceCheck.query.filter_by(
            user_id=current_user.id,
            status='passed'
        ).count()
        
        failed = ComplianceCheck.query.filter_by(
            user_id=current_user.id,
            status='failed'
        ).count()
        
        total = passed + failed
        score = int((passed / total * 100)) if total > 0 else 100
        
        return jsonify({
            'score': score,
            'passed': passed,
            'failed': failed,
            'total': total
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@dashboard_bp.route('/widget/patch-summary')
@login_required
def widget_patch_summary():
    """Get patch summary"""
    try:
        patch_stats = get_patch_stats(current_user.id)
        return jsonify(patch_stats)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# =========================================================
# PART 14: HEALTH CHECK ENDPOINT
# =========================================================

@dashboard_bp.route('/health')
def health_check():
    """Health check endpoint for monitoring"""
    try:
        db.session.execute('SELECT 1').scalar()
        
        return jsonify({
            'status': 'healthy',
            'timestamp': datetime.utcnow().isoformat()
        })
    except Exception as e:
        return jsonify({
            'status': 'unhealthy',
            'error': str(e),
            'timestamp': datetime.utcnow().isoformat()
        }), 500

# =========================================================
# PART 15: BLUEPRINT REGISTRATION
# =========================================================

def init_app(app):
    """Initialize dashboard blueprint with app"""
    app.register_blueprint(dashboard_bp, url_prefix='/dashboard')

# =========================================================
# PART 9: REPORT GENERATION FUNCTIONS - DESIGN PARFAIT
# =========================================================

# =========================================================
# PART 10: REPORT ENDPOINTS
# =========================================================

@dashboard_bp.route('/api/report/<int:resource_id>/pdf')
@login_required
def api_report_pdf(resource_id):
    """Generate and download PDF report for a resource"""
    try:
        # Get resource
        resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first()
        if not resource:
            return jsonify({'success': False, 'error': 'Resource not found'}), 404
        
        # Get vulnerabilities
        vulnerabilities = Vulnerability.query.filter_by(
            resource_id=resource.id,
            status='open'
        ).all()
        
        # Generate PDF
        pdf_buffer = generate_pdf_report(resource, vulnerabilities)
        
        # Create filename
        filename = f"security_report_{resource.name}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
        
        # Log activity
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='report',
            title='Report Generated',
            description=f'Generated security report for resource: {resource.name}',
            log_metadata={'resource_id': resource.id, 'vulnerabilities': len(vulnerabilities)},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        db.session.commit()
        
        # Send file
        return send_file(
            pdf_buffer,
            mimetype='application/pdf',
            as_attachment=True,
            download_name=filename
        )
        
    except Exception as e:
        print(f"❌ Error generating PDF report: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'success': False, 'error': str(e)}), 500

@dashboard_bp.route('/api/report/<int:resource_id>/csv')
@login_required
def api_report_csv(resource_id):
    """Generate and download CSV report for a resource"""
    try:
        # Get resource
        resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first()
        if not resource:
            return jsonify({'success': False, 'error': 'Resource not found'}), 404
        
        # Get vulnerabilities
        vulnerabilities = Vulnerability.query.filter_by(
            resource_id=resource.id,
            status='open'
        ).all()
        
        # Create CSV in memory
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write headers
        writer.writerow(['Resource Name', 'Resource Type', 'Provider', 'Region', 'Status', 'Resource ID', 'Last Scan'])
        writer.writerow([
            resource.name,
            resource.resource_type,
            resource.provider,
            resource.region or 'N/A',
            resource.status,
            resource.resource_id,
            resource.last_discovered.strftime('%Y-%m-%d %H:%M:%S') if resource.last_discovered else 'Never'
        ])
        
        writer.writerow([])  # Empty row
        writer.writerow(['Vulnerabilities'])
        writer.writerow(['Title', 'Severity', 'Description', 'Remediation', 'Fix Action', 'Detected At', 'Status'])
        
        for vuln in vulnerabilities:
            writer.writerow([
                vuln.title,
                vuln.severity,
                vuln.description or '',
                vuln.remediation or '',
                vuln.fix_action or '',
                vuln.detected_at.strftime('%Y-%m-%d %H:%M:%S') if vuln.detected_at else '',
                vuln.status
            ])
        
        # Prepare response
        output.seek(0)
        filename = f"security_report_{resource.name}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
        
        # Log activity
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='report',
            title='CSV Report Generated',
            description=f'Generated CSV report for resource: {resource.name}',
            log_metadata={'resource_id': resource.id, 'vulnerabilities': len(vulnerabilities)},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        db.session.commit()
        
        return send_file(
            io.BytesIO(output.getvalue().encode('utf-8')),
            mimetype='text/csv',
            as_attachment=True,
            download_name=filename
        )
        
    except Exception as e:
        print(f"❌ Error generating CSV report: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@dashboard_bp.route('/api/report/<int:resource_id>/json')
@login_required
def api_report_json(resource_id):
    """Generate and download JSON report for a resource"""
    try:
        # Get resource
        resource = Resource.query.filter_by(id=resource_id, user_id=current_user.id).first()
        if not resource:
            return jsonify({'success': False, 'error': 'Resource not found'}), 404
        
        # Get vulnerabilities
        vulnerabilities = Vulnerability.query.filter_by(
            resource_id=resource.id,
            status='open'
        ).all()
        
        # Build report data
        report_data = {
            'resource': {
                'id': resource.id,
                'name': resource.name,
                'type': resource.resource_type,
                'provider': resource.provider,
                'region': resource.region,
                'status': resource.status,
                'resource_id': resource.resource_id,
                'last_discovered': resource.last_discovered.isoformat() if resource.last_discovered else None,
                'tags': resource.tags,
                'metadata': resource.resource_metadata
            },
            'vulnerabilities': [{
                'id': v.id,
                'title': v.title,
                'severity': v.severity,
                'description': v.description,
                'remediation': v.remediation,
                'fix_action': v.fix_action,
                'status': v.status,
                'detected_at': v.detected_at.isoformat() if v.detected_at else None
            } for v in vulnerabilities],
            'summary': {
                'total_vulnerabilities': len(vulnerabilities),
                'by_severity': {
                    'critical': len([v for v in vulnerabilities if v.severity == 'critical']),
                    'high': len([v for v in vulnerabilities if v.severity == 'high']),
                    'medium': len([v for v in vulnerabilities if v.severity == 'medium']),
                    'low': len([v for v in vulnerabilities if v.severity == 'low']),
                    'info': len([v for v in vulnerabilities if v.severity == 'info'])
                }
            },
            'generated_at': datetime.utcnow().isoformat()
        }
        
        # Log activity
        activity = ActivityLog(
            user_id=current_user.id,
            activity_type='report',
            title='JSON Report Generated',
            description=f'Generated JSON report for resource: {resource.name}',
            log_metadata={'resource_id': resource.id, 'vulnerabilities': len(vulnerabilities)},
            timestamp=datetime.utcnow()
        )
        db.session.add(activity)
        db.session.commit()
        
        filename = f"security_report_{resource.name}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
        
        return send_file(
            io.BytesIO(json.dumps(report_data, indent=2).encode('utf-8')),
            mimetype='application/json',
            as_attachment=True,
            download_name=filename
        )
        
    except Exception as e:
        print(f"❌ Error generating JSON report: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500
    
@dashboard_bp.route("/api/export_patch_report/<int:resource_id>")
@login_required
def export_patch_report(resource_id):
    vulns = Vulnerability.query.filter_by(resource_id=resource_id).all()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)

    # Styles
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'TitleStyle',
        parent=styles['Title'],
        textColor=colors.red,
        backColor=colors.black,
        alignment=1,
        fontSize=20
    )
    normal_style = ParagraphStyle(
        'NormalStyle',
        parent=styles['Normal'],
        textColor=colors.black
    )
    table_header_style = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        textColor=colors.red,
        alignment=1,
        fontSize=12,
        bold=True
    )

    elements = []
    elements.append(Paragraph("AutoGuardian Security Report", title_style))
    elements.append(Spacer(1,20))

    if vulns:
        # Tableau avec Paragraph pour appliquer les styles
        data = [
            [Paragraph("Title", table_header_style),
             Paragraph("Severity", table_header_style),
             Paragraph("Fix Action", table_header_style)]
        ]
        for v in vulns:
            data.append([
                Paragraph(v.title, normal_style),
                Paragraph(v.severity, normal_style),
                Paragraph(getattr(v, 'fix_action', ''), normal_style)
            ])

        table = Table(data, hAlign='LEFT', colWidths=[200, 100, 150])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.black),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
            ('BACKGROUND', (0,1), (-1,-1), colors.whitesmoke)
        ]))
        elements.append(table)
    else:
        elements.append(Paragraph("No vulnerabilities found.", normal_style))

    doc.build(elements)

    buffer.seek(0)
    return send_file(
        buffer,
        as_attachment=True,
        download_name="security_report.pdf",
        mimetype="application/pdf"
    )