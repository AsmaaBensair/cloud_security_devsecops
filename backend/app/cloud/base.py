# backend/app/cloud/base.py
from abc import ABC, abstractmethod
from typing import List, Dict, Any
import json

class CloudProvider(ABC):
    """Base class for all cloud providers"""
    
    def __init__(self, credentials: Dict[str, Any], config: Dict[str, Any] = None):
        self.credentials = credentials
        self.config = config or {}
        self.connected = False
        
    @abstractmethod
    def connect(self) -> bool:
        """Establish connection to the cloud"""
        pass
    
    @abstractmethod
    def discover_resources(self) -> List[Dict[str, Any]]:
        """Discover all resources in the cloud"""
        pass
    
    @abstractmethod
    def get_resource_details(self, resource_id: str) -> Dict[str, Any]:
        """Get detailed information about a specific resource"""
        pass
    
    @abstractmethod
    def check_health(self) -> Dict[str, Any]:
        """Check health/connectivity status"""
        pass
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert provider to dictionary"""
        return {
            'type': self.__class__.__name__,
            'connected': self.connected,
            'config': self.config
        }