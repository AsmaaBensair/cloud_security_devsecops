# backend/app/cloud/private.py
import paramiko
import socket
import platform
import json
from typing import List, Dict, Any
from datetime import datetime
from .base import CloudProvider

class PrivateProvider(CloudProvider):
    """Private/On-premise Cloud Provider Implementation"""
    
    def __init__(self, credentials: Dict[str, Any], config: Dict[str, Any] = None):
        super().__init__(credentials, config)
        self.ssh_client = None
        
    def connect(self) -> bool:
        """Connect to private server via SSH"""
        try:
            self.ssh_client = paramiko.SSHClient()
            self.ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            self.ssh_client.connect(
                hostname=self.credentials.get('hostname'),
                port=self.credentials.get('port', 22),
                username=self.credentials.get('username'),
                password=self.credentials.get('password'),
                key_filename=self.credentials.get('key_filename'),
                timeout=10
            )
            
            self.connected = True
            return True
            
        except paramiko.AuthenticationException:
            print("Authentication failed")
            self.connected = False
            return False
        except paramiko.SSHException as e:
            print(f"SSH connection failed: {e}")
            self.connected = False
            return False
        except socket.timeout:
            print("Connection timeout")
            self.connected = False
            return False
        except Exception as e:
            print(f"Unexpected error: {e}")
            self.connected = False
            return False
    
    def discover_resources(self) -> List[Dict[str, Any]]:
        """Discover resources on private server"""
        if not self.connected:
            if not self.connect():
                return []
        
        resources = []
        
        try:
            # Get server info
            server_info = self._get_server_info()
            resources.append(server_info)
            
            # Get running processes
            processes = self._get_running_processes()
            resources.extend(processes)
            
            # Get network info
            network_info = self._get_network_info()
            resources.extend(network_info)
            
            # Get disk usage
            disk_info = self._get_disk_info()
            resources.extend(disk_info)
            
        except Exception as e:
            print(f"Error discovering resources: {e}")
        
        return resources
    
    def _execute_command(self, command: str) -> str:
        """Execute a command via SSH and return output"""
        stdin, stdout, stderr = self.ssh_client.exec_command(command)
        return stdout.read().decode().strip()
    
    def _get_server_info(self) -> Dict[str, Any]:
        """Get basic server information"""
        hostname = self._execute_command('hostname')
        os_info = self._execute_command('cat /etc/os-release | grep PRETTY_NAME')
        kernel = self._execute_command('uname -r')
        uptime = self._execute_command('uptime -p')
        
        return {
            'id': hostname,
            'type': 'server',
            'name': hostname,
            'os': os_info.replace('PRETTY_NAME=', '').strip('"'),
            'kernel': kernel,
            'uptime': uptime,
            'hostname': self.credentials.get('hostname'),
            'provider': 'private'
        }
    
    def _get_running_processes(self) -> List[Dict[str, Any]]:
        """Get list of running processes"""
        processes = []
        ps_output = self._execute_command('ps aux --sort=-%cpu | head -20')
        
        lines = ps_output.split('\n')[1:]  # Skip header
        for i, line in enumerate(lines):
            if line:
                parts = line.split()
                if len(parts) >= 11:
                    process_data = {
                        'id': f"process_{i}",
                        'type': 'process',
                        'name': parts[10][:50] if len(parts) > 10 else 'Unknown',
                        'user': parts[0],
                        'cpu': parts[2],
                        'memory': parts[3],
                        'command': ' '.join(parts[10:])[:100],
                        'provider': 'private'
                    }
                    processes.append(process_data)
        
        return processes
    
    def _get_network_info(self) -> List[Dict[str, Any]]:
        """Get network interface information"""
        network_info = []
        ip_output = self._execute_command('ip -4 addr show')
        
        lines = ip_output.split('\n')
        current_interface = None
        
        for line in lines:
            if line.strip().startswith('inet '):
                parts = line.strip().split()
                if current_interface and len(parts) >= 2:
                    ip_data = {
                        'id': f"net_{current_interface}",
                        'type': 'network',
                        'name': current_interface,
                        'ip_address': parts[1].split('/')[0],
                        'interface': current_interface,
                        'provider': 'private'
                    }
                    network_info.append(ip_data)
            elif ':' in line:
                current_interface = line.split(':')[1].strip()
        
        return network_info
    
    def _get_disk_info(self) -> List[Dict[str, Any]]:
        """Get disk usage information"""
        disk_info = []
        df_output = self._execute_command('df -h')
        
        lines = df_output.split('\n')[1:]  # Skip header
        for i, line in enumerate(lines):
            if line:
                parts = line.split()
                if len(parts) >= 6:
                    disk_data = {
                        'id': f"disk_{i}",
                        'type': 'disk',
                        'name': parts[0],
                        'mount_point': parts[5],
                        'total': parts[1],
                        'used': parts[2],
                        'available': parts[3],
                        'use_percentage': parts[4],
                        'provider': 'private'
                    }
                    disk_info.append(disk_data)
        
        return disk_info
    
    def get_resource_details(self, resource_id: str) -> Dict[str, Any]:
        """Get detailed information about a specific resource"""
        # This can be extended based on resource type
        return {'id': resource_id, 'details': 'Private resource details not implemented'}
    
    def check_health(self) -> Dict[str, Any]:
        """Check SSH connection health"""
        try:
            if self.ssh_client and self.connected:
                # Try to execute a simple command
                self._execute_command('echo "health_check"')
                return {
                    'status': 'healthy',
                    'message': 'SSH connection is working',
                    'timestamp': datetime.utcnow().isoformat()
                }
            else:
                return {
                    'status': 'unhealthy',
                    'message': 'SSH connection is not established',
                    'timestamp': datetime.utcnow().isoformat()
                }
        except Exception as e:
            return {
                'status': 'unhealthy',
                'message': f'SSH health check failed: {str(e)}',
                'timestamp': datetime.utcnow().isoformat()
            }