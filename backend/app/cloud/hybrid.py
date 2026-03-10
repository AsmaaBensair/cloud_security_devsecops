# backend/app/cloud/hybrid.py
from typing import List, Dict, Any
from datetime import datetime
from .base import CloudProvider
from .aws import AWSProvider
from .private import PrivateProvider

class HybridProvider(CloudProvider):
    """Hybrid Cloud Provider (AWS + Private)"""
    
    def __init__(self, credentials: Dict[str, Any], config: Dict[str, Any] = None):
        super().__init__(credentials, config)
        self.providers = []
        
    def connect(self) -> bool:
        """Connect to all configured providers"""
        self.providers = []
        
        # Connect to AWS if credentials provided
        if self.credentials.get('aws'):
            aws_provider = AWSProvider(self.credentials['aws'])
            if aws_provider.connect():
                self.providers.append(aws_provider)
        
        # Connect to Private servers if credentials provided
        if self.credentials.get('private_servers'):
            for server_creds in self.credentials['private_servers']:
                private_provider = PrivateProvider(server_creds)
                if private_provider.connect():
                    self.providers.append(private_provider)
        
        self.connected = len(self.providers) > 0
        return self.connected
    
    def discover_resources(self) -> List[Dict[str, Any]]:
        """Discover resources from all providers"""
        all_resources = []
        
        for provider in self.providers:
            try:
                resources = provider.discover_resources()
                all_resources.extend(resources)
            except Exception as e:
                print(f"Error discovering resources from {provider.__class__.__name__}: {e}")
        
        return all_resources
    
    def get_resource_details(self, resource_id: str) -> Dict[str, Any]:
        """Get details from appropriate provider"""
        for provider in self.providers:
            # You might need a way to identify which provider owns which resource
            pass
        return {'id': resource_id, 'details': 'Hybrid resource details'}
    
    def check_health(self) -> Dict[str, Any]:
        """Check health of all providers"""
        health_status = {
            'status': 'healthy',
            'providers': [],
            'timestamp': datetime.utcnow().isoformat()
        }
        
        for provider in self.providers:
            provider_health = provider.check_health()
            health_status['providers'].append({
                'type': provider.__class__.__name__,
                'health': provider_health
            })
            
            if provider_health.get('status') != 'healthy':
                health_status['status'] = 'degraded'
        
        if not self.providers:
            health_status['status'] = 'unhealthy'
            health_status['message'] = 'No providers connected'
        
        return health_status