"""
Public IP Security Detector
"""

import logging
from typing import Dict, List, Optional
from azure.mgmt.network import NetworkManagementClient


class PublicIPDetector:
    """Detector for Public IP security issues"""
    
    def __init__(self, network_client: NetworkManagementClient):
        self.network_client = network_client
        self.logger = logging.getLogger(__name__)
        
        # Sensitive resource types that shouldn't have public IPs
        self.sensitive_resources = {
            'Microsoft.Compute/virtualMachines',
            'Microsoft.ContainerService/managedClusters',
            'Microsoft.DBforPostgreSQL/servers',
            'Microsoft.DBforMySQL/servers',
            'Microsoft.Sql/servers',
            'Microsoft.Cache/Redis',
            'Microsoft.Storage/storageAccounts'
        }
    
    def scan(self, resource_group: Optional[str] = None) -> List[Dict]:
        """Scan Public IPs for security issues"""
        issues = []
        
        try:
            # Get Public IPs
            if resource_group:
                public_ips = self.network_client.public_ip_addresses.list(resource_group)
            else:
                public_ips = self.network_client.public_ip_addresses.list_all()
            
            for public_ip in public_ips:
                ip_issues = self._analyze_public_ip(public_ip)
                issues.extend(ip_issues)
                
        except Exception as e:
            self.logger.error(f"Error scanning Public IPs: {e}")
        
        return issues
    
    def _analyze_public_ip(self, public_ip) -> List[Dict]:
        """Analyze a single Public IP for security issues"""
        issues = []
        
        try:
            # Check if Public IP is attached to a sensitive resource
            if public_ip.ip_configuration:
                resource_id = public_ip.ip_configuration.id
                resource_type = self._get_resource_type_from_id(resource_id)
                
                if resource_type in self.sensitive_resources:
                    issues.append({
                        'title': f"Public IP attached to sensitive resource",
                        'severity': 'high',
                        'description': f"Public IP '{public_ip.name}' is attached to a sensitive resource type: {resource_type}",
                        'resource_id': public_ip.id,
                        'resource_name': public_ip.name,
                        'attached_resource': resource_type,
                        'fix_suggestion': f"Consider removing public IP from {resource_type} or use private endpoints instead"
                    })
            
            # Check for unused Public IPs
            if not public_ip.ip_configuration:
                issues.append({
                    'title': f"Unused Public IP detected",
                    'severity': 'medium',
                    'description': f"Public IP '{public_ip.name}' is not attached to any resource",
                    'resource_id': public_ip.id,
                    'resource_name': public_ip.name,
                    'fix_suggestion': f"Remove unused Public IP '{public_ip.name}' to reduce costs and attack surface"
                })
            
            # Check for static IPs that might be unnecessary
            if public_ip.public_ip_allocation_method == 'Static':
                # Additional checks for static IPs can be added here
                pass
            
            # Check for DNS settings that might expose the resource
            if public_ip.dns_settings and public_ip.dns_settings.domain_name_label:
                issues.append({
                    'title': f"Public IP has DNS label",
                    'severity': 'low',
                    'description': f"Public IP '{public_ip.name}' has DNS label '{public_ip.dns_settings.domain_name_label}' which may expose the resource",
                    'resource_id': public_ip.id,
                    'resource_name': public_ip.name,
                    'dns_label': public_ip.dns_settings.domain_name_label,
                    'fix_suggestion': f"Review if DNS label '{public_ip.dns_settings.domain_name_label}' is necessary for Public IP '{public_ip.name}'"
                })
        
        except Exception as e:
            self.logger.error(f"Error analyzing Public IP {public_ip.name}: {e}")
        
        return issues
    
    def _get_resource_type_from_id(self, resource_id: str) -> str:
        """Extract resource type from Azure resource ID"""
        try:
            parts = resource_id.split('/')
            if len(parts) >= 8:
                return f"{parts[6]}/{parts[7]}"
            return "Unknown"
        except Exception:
            return "Unknown"
