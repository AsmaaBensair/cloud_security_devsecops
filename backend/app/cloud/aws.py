# backend/app/cloud/aws.py
import boto3
from botocore.exceptions import ClientError
from typing import List, Dict, Any
from datetime import datetime
from .base import CloudProvider
import json

class AWSProvider(CloudProvider):
    """AWS Cloud Provider Implementation"""
    
    def __init__(self, credentials: Dict[str, Any], config: Dict[str, Any] = None):
        super().__init__(credentials, config)
        self.region = credentials.get('region', 'us-east-1')
        self.clients = {}
        
    def connect(self) -> bool:
        """Connect to AWS using credentials"""
        try:
            # Test connection with a simple API call
            self.ec2_client = boto3.client(
                'ec2',
                aws_access_key_id=self.credentials.get('access_key_id'),
                aws_secret_access_key=self.credentials.get('secret_access_key'),
                region_name=self.region
            )
            
            # Try to describe instances (will fail if credentials are invalid)
            self.ec2_client.describe_instances(MaxResults=1)
            
            # Initialize other clients
            self.s3_client = boto3.client(
                's3',
                aws_access_key_id=self.credentials.get('access_key_id'),
                aws_secret_access_key=self.credentials.get('secret_access_key'),
                region_name=self.region
            )
            
            self.rds_client = boto3.client(
                'rds',
                aws_access_key_id=self.credentials.get('access_key_id'),
                aws_secret_access_key=self.credentials.get('secret_access_key'),
                region_name=self.region
            )
            
            self.connected = True
            return True
            
        except ClientError as e:
            print(f"AWS Connection Error: {e}")
            self.connected = False
            return False
        except Exception as e:
            print(f"Unexpected Error: {e}")
            self.connected = False
            return False
    
    def discover_resources(self) -> List[Dict[str, Any]]:
        """Discover AWS resources"""
        if not self.connected:
            if not self.connect():
                return []
        
        all_resources = []
        
        # Discover EC2 Instances
        try:
            ec2_resources = self._discover_ec2_instances()
            all_resources.extend(ec2_resources)
        except Exception as e:
            print(f"Error discovering EC2: {e}")
        
        # Discover S3 Buckets
        try:
            s3_resources = self._discover_s3_buckets()
            all_resources.extend(s3_resources)
        except Exception as e:
            print(f"Error discovering S3: {e}")
        
        # Discover RDS Instances
        try:
            rds_resources = self._discover_rds_instances()
            all_resources.extend(rds_resources)
        except Exception as e:
            print(f"Error discovering RDS: {e}")
        
        return all_resources
    
    def _discover_ec2_instances(self) -> List[Dict[str, Any]]:
        """Discover EC2 instances"""
        instances = []
        
        response = self.ec2_client.describe_instances()
        
        for reservation in response['Reservations']:
            for instance in reservation['Instances']:
                instance_data = {
                    'id': instance['InstanceId'],
                    'type': 'ec2',
                    'name': self._get_instance_name(instance),
                    'status': instance['State']['Name'],
                    'instance_type': instance['InstanceType'],
                    'launch_time': instance['LaunchTime'].isoformat(),
                    'public_ip': instance.get('PublicIpAddress'),
                    'private_ip': instance.get('PrivateIpAddress'),
                    'vpc_id': instance.get('VpcId'),
                    'subnet_id': instance.get('SubnetId'),
                    'security_groups': [
                        sg['GroupName'] for sg in instance.get('SecurityGroups', [])
                    ],
                    'tags': instance.get('Tags', []),
                    'region': self.region,
                    'provider': 'aws'
                }
                instances.append(instance_data)
        
        return instances
    
    def _discover_s3_buckets(self) -> List[Dict[str, Any]]:
        """Discover S3 buckets"""
        buckets = []
        
        response = self.s3_client.list_buckets()
        
        for bucket in response['Buckets']:
            bucket_data = {
                'id': bucket['Name'],
                'type': 's3',
                'name': bucket['Name'],
                'creation_date': bucket['CreationDate'].isoformat(),
                'region': self.region,
                'provider': 'aws'
            }
            
            # Try to get bucket location
            try:
                location = self.s3_client.get_bucket_location(Bucket=bucket['Name'])
                bucket_data['location'] = location.get('LocationConstraint', self.region)
            except:
                bucket_data['location'] = self.region
            
            buckets.append(bucket_data)
        
        return buckets
    
    def _discover_rds_instances(self) -> List[Dict[str, Any]]:
        """Discover RDS instances"""
        instances = []
        
        response = self.rds_client.describe_db_instances()
        
        for db_instance in response['DBInstances']:
            instance_data = {
                'id': db_instance['DBInstanceIdentifier'],
                'type': 'rds',
                'name': db_instance['DBInstanceIdentifier'],
                'status': db_instance['DBInstanceStatus'],
                'engine': db_instance['Engine'],
                'engine_version': db_instance['EngineVersion'],
                'instance_class': db_instance['DBInstanceClass'],
                'storage': db_instance['AllocatedStorage'],
                'endpoint': db_instance.get('Endpoint', {}).get('Address'),
                'port': db_instance.get('Endpoint', {}).get('Port'),
                'multi_az': db_instance['MultiAZ'],
                'region': self.region,
                'provider': 'aws'
            }
            instances.append(instance_data)
        
        return instances
    
    def _get_instance_name(self, instance: Dict[str, Any]) -> str:
        """Extract name from instance tags"""
        if 'Tags' in instance:
            for tag in instance['Tags']:
                if tag['Key'] == 'Name':
                    return tag['Value']
        return instance['InstanceId']
    
    def get_resource_details(self, resource_id: str) -> Dict[str, Any]:
        """Get detailed information about a specific resource"""
        # Implementation based on resource type
        # You can extend this based on your needs
        return {'id': resource_id, 'details': 'Not implemented yet'}
    
    def check_health(self) -> Dict[str, Any]:
        """Check AWS connection health"""
        try:
            self.ec2_client.describe_regions()
            return {
                'status': 'healthy',
                'message': 'AWS connection is working',
                'timestamp': datetime.utcnow().isoformat()
            }
        except ClientError as e:
            return {
                'status': 'unhealthy',
                'message': f'AWS connection failed: {str(e)}',
                'timestamp': datetime.utcnow().isoformat()
            }