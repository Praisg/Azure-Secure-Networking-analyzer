"""
Route Table Security Detector
"""

import logging
from typing import Dict, List, Optional
from azure.mgmt.network import NetworkManagementClient


class RouteDetector:
    """Detector for Route Table security issues"""
    
    def __init__(self, network_client: NetworkManagementClient):
        self.network_client = network_client
        self.logger = logging.getLogger(__name__)
    
    def scan(self, resource_group: Optional[str] = None) -> List[Dict]:
        """Scan Route Tables for security issues"""
        issues = []
        
        try:
            # Get Route Tables
            if resource_group:
                route_tables = self.network_client.route_tables.list(resource_group)
            else:
                route_tables = self.network_client.route_tables.list_all()
            
            for route_table in route_tables:
                route_issues = self._analyze_route_table(route_table)
                issues.extend(route_issues)
                
        except Exception as e:
            self.logger.error(f"Error scanning Route Tables: {e}")
        
        return issues
    
    def _analyze_route_table(self, route_table) -> List[Dict]:
        """Analyze a single Route Table for security issues"""
        issues = []
        
        try:
            # Check for routes that bypass security
            if route_table.routes:
                for route in route_table.routes:
                    route_issues = self._analyze_route(route, route_table.name)
                    issues.extend(route_issues)
            
            # Check for missing default route
            has_default_route = False
            if route_table.routes:
                for route in route_table.routes:
                    if route.address_prefix == '0.0.0.0/0':
                        has_default_route = True
                        break
            
            if not has_default_route:
                issues.append({
                    'title': f"Route Table {route_table.name} missing default route",
                    'severity': 'medium',
                    'description': f"Route Table '{route_table.name}' does not have a default route (0.0.0.0/0)",
                    'resource_id': route_table.id,
                    'resource_name': route_table.name,
                    'fix_suggestion': f"Add a default route to Route Table '{route_table.name}' if internet access is required"
                })
        
        except Exception as e:
            self.logger.error(f"Error analyzing Route Table {route_table.name}: {e}")
        
        return issues
    
    def _analyze_route(self, route, route_table_name: str) -> List[Dict]:
        """Analyze individual route for security issues"""
        issues = []
        
        try:
            # Check for routes that bypass firewall
            if route.next_hop_type == 'VirtualNetworkGateway':
                issues.append({
                    'title': f"Route bypasses firewall",
                    'severity': 'high',
                    'description': f"Route '{route.name}' in Route Table '{route_table_name}' routes traffic through Virtual Network Gateway, bypassing firewall",
                    'resource_id': route.id,
                    'resource_name': route_table_name,
                    'route_name': route.name,
                    'next_hop': route.next_hop_type,
                    'fix_suggestion': f"Review route '{route.name}' to ensure it doesn't bypass security controls"
                })
            
            # Check for routes to internet that bypass security
            if route.address_prefix == '0.0.0.0/0' and route.next_hop_type == 'Internet':
                issues.append({
                    'title': f"Route allows direct internet access",
                    'severity': 'medium',
                    'description': f"Route '{route.name}' in Route Table '{route_table_name}' allows direct internet access",
                    'resource_id': route.id,
                    'resource_name': route_table_name,
                    'route_name': route.name,
                    'next_hop': route.next_hop_type,
                    'fix_suggestion': f"Consider routing internet traffic through Azure Firewall instead of direct access"
                })
            
            # Check for overly broad address prefixes
            if route.address_prefix and '/' in route.address_prefix:
                prefix_parts = route.address_prefix.split('/')
                if len(prefix_parts) == 2:
                    try:
                        prefix_length = int(prefix_parts[1])
                        if prefix_length < 16:  # Very broad prefix
                            issues.append({
                                'title': f"Route has overly broad address prefix",
                                'severity': 'medium',
                                'description': f"Route '{route.name}' in Route Table '{route_table_name}' has a very broad address prefix: {route.address_prefix}",
                                'resource_id': route.id,
                                'resource_name': route_table_name,
                                'route_name': route.name,
                                'address_prefix': route.address_prefix,
                                'fix_suggestion': f"Review if the broad address prefix '{route.address_prefix}' is necessary for route '{route.name}'"
                            })
                    except ValueError:
                        pass
        
        except Exception as e:
            self.logger.error(f"Error analyzing route {route.name}: {e}")
        
        return issues
