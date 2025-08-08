"""
Azure Firewall Security Detector
"""

import logging
from typing import Dict, List, Optional
from azure.mgmt.network import NetworkManagementClient


class FirewallDetector:
    """Detector for Azure Firewall security issues"""
    
    def __init__(self, network_client: NetworkManagementClient):
        self.network_client = network_client
        self.logger = logging.getLogger(__name__)
    
    def scan(self, resource_group: Optional[str] = None) -> List[Dict]:
        """Scan Azure Firewalls for security issues"""
        issues = []
        
        try:
            # Get Azure Firewalls
            if resource_group:
                firewalls = self.network_client.azure_firewalls.list(resource_group)
            else:
                firewalls = self.network_client.azure_firewalls.list_all()
            
            for firewall in firewalls:
                firewall_issues = self._analyze_firewall(firewall)
                issues.extend(firewall_issues)
                
        except Exception as e:
            self.logger.error(f"Error scanning Azure Firewalls: {e}")
        
        return issues
    
    def _analyze_firewall(self, firewall) -> List[Dict]:
        """Analyze a single Azure Firewall for security issues"""
        issues = []
        
        try:
            # Check for missing firewall policy
            if not firewall.firewall_policy:
                issues.append({
                    'title': f"Azure Firewall {firewall.name} has no policy",
                    'severity': 'high',
                    'description': f"Azure Firewall '{firewall.name}' is not associated with any firewall policy",
                    'resource_id': firewall.id,
                    'resource_name': firewall.name,
                    'fix_suggestion': f"Create and associate a firewall policy with Azure Firewall '{firewall.name}'"
                })
        
        except Exception as e:
            self.logger.error(f"Error analyzing Azure Firewall {firewall.name}: {e}")
        
        return issues
