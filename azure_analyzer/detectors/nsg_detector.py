"""
Network Security Group (NSG) Security Detector
"""

import logging
import ipaddress
from typing import Dict, List, Optional
from azure.mgmt.network import NetworkManagementClient


class NSGDetector:
    """Detector for NSG security issues"""
    
    def __init__(self, network_client: NetworkManagementClient):
        self.network_client = network_client
        self.logger = logging.getLogger(__name__)
        
        # Critical ports that should not be open to internet
        self.critical_ports = {
            22,    # SSH
            23,    # Telnet
            3389,  # RDP
            1433,  # SQL Server
            3306,  # MySQL
            5432,  # PostgreSQL
            6379,  # Redis
            27017, # MongoDB
            9200,  # Elasticsearch
            5601,  # Kibana
        }
        
        # Internet CIDR blocks
        self.internet_cidrs = [
            ipaddress.IPv4Network('0.0.0.0/0')
        ]
    
    def scan(self, resource_group: Optional[str] = None) -> List[Dict]:
        """Scan NSGs for security issues"""
        issues = []
        
        try:
            # Get NSGs
            if resource_group:
                nsgs = self.network_client.network_security_groups.list(resource_group)
            else:
                nsgs = self.network_client.network_security_groups.list_all()
            
            for nsg in nsgs:
                nsg_issues = self._analyze_nsg(nsg)
                issues.extend(nsg_issues)
                
        except Exception as e:
            self.logger.error(f"Error scanning NSGs: {e}")
        
        return issues
    
    def _analyze_nsg(self, nsg) -> List[Dict]:
        """Analyze a single NSG for security issues"""
        issues = []
        
        try:
            # Analyze inbound rules
            if nsg.security_rules:
                for rule in nsg.security_rules:
                    if rule.direction == 'Inbound':
                        rule_issues = self._analyze_inbound_rule(rule, nsg.name)
                        issues.extend(rule_issues)
            
            # Check for overly permissive rules
            permissive_issues = self._check_overly_permissive_rules(nsg)
            issues.extend(permissive_issues)
            
            # Check for missing deny rules
            missing_deny_issues = self._check_missing_deny_rules(nsg)
            issues.extend(missing_deny_issues)
            
        except Exception as e:
            self.logger.error(f"Error analyzing NSG {nsg.name}: {e}")
        
        return issues
    
    def _analyze_inbound_rule(self, rule, nsg_name: str) -> List[Dict]:
        """Analyze an inbound security rule"""
        issues = []
        
        try:
            # Check if rule allows traffic from internet
            if self._is_internet_source(rule.source_address_prefix):
                # Check for critical ports
                if self._has_critical_ports(rule):
                    issues.append({
                        'title': f"NSG {nsg_name} allows internet access to critical port(s)",
                        'severity': 'critical',
                        'description': f"Rule '{rule.name}' in NSG '{nsg_name}' allows inbound traffic from internet to critical port(s): {rule.destination_port_range}",
                        'resource_id': rule.id,
                        'resource_name': nsg_name,
                        'rule_name': rule.name,
                        'ports': rule.destination_port_range,
                        'protocol': rule.protocol,
                        'fix_suggestion': f"Restrict access to port {rule.destination_port_range} from specific IP ranges only, not from internet (0.0.0.0/0)"
                    })
                
                # Check for overly broad port ranges
                if self._is_overly_broad_ports(rule):
                    issues.append({
                        'title': f"NSG {nsg_name} has overly broad port range",
                        'severity': 'high',
                        'description': f"Rule '{rule.name}' in NSG '{nsg_name}' allows traffic to a broad port range: {rule.destination_port_range}",
                        'resource_id': rule.id,
                        'resource_name': nsg_name,
                        'rule_name': rule.name,
                        'ports': rule.destination_port_range,
                        'fix_suggestion': f"Restrict port range in rule '{rule.name}' to specific required ports only"
                    })
                
                # Check for any protocol
                if rule.protocol == '*':
                    issues.append({
                        'title': f"NSG {nsg_name} allows all protocols from internet",
                        'severity': 'high',
                        'description': f"Rule '{rule.name}' in NSG '{nsg_name}' allows all protocols from internet",
                        'resource_id': rule.id,
                        'resource_name': nsg_name,
                        'rule_name': rule.name,
                        'protocol': rule.protocol,
                        'fix_suggestion': f"Restrict protocol in rule '{rule.name}' to specific required protocols (TCP/UDP/ICMP)"
                    })
            
            # Check for overly broad source ranges
            if self._is_overly_broad_source(rule):
                issues.append({
                    'title': f"NSG {nsg_name} has overly broad source range",
                    'severity': 'medium',
                    'description': f"Rule '{rule.name}' in NSG '{nsg_name}' has a very broad source address range",
                    'resource_id': rule.id,
                    'resource_name': nsg_name,
                    'rule_name': rule.name,
                    'source_range': rule.source_address_prefix,
                    'fix_suggestion': f"Restrict source address range in rule '{rule.name}' to specific required IP ranges"
                })
        
        except Exception as e:
            self.logger.error(f"Error analyzing rule {rule.name}: {e}")
        
        return issues
    
    def _is_internet_source(self, source_prefix: str) -> bool:
        """Check if source prefix represents internet access"""
        if not source_prefix:
            return False
        
        try:
            if source_prefix == '*':
                return True
            
            source_network = ipaddress.IPv4Network(source_prefix, strict=False)
            
            for internet_cidr in self.internet_cidrs:
                if source_network.subnet_of(internet_cidr) and source_network.prefixlen < 16:
                    return True
            
            return False
        except Exception:
            return False
    
    def _has_critical_ports(self, rule) -> bool:
        """Check if rule involves critical ports"""
        if not rule.destination_port_range:
            return False
        
        try:
            if rule.destination_port_range == '*':
                return True
            
            # Parse port range
            if '-' in rule.destination_port_range:
                start_port, end_port = map(int, rule.destination_port_range.split('-'))
                rule_ports = set(range(start_port, end_port + 1))
            else:
                rule_ports = {int(rule.destination_port_range)}
            
            # Check for intersection with critical ports
            return bool(rule_ports.intersection(self.critical_ports))
        
        except Exception:
            return False
    
    def _is_overly_broad_ports(self, rule) -> bool:
        """Check if rule has overly broad port range"""
        if not rule.destination_port_range:
            return False
        
        try:
            if rule.destination_port_range == '*':
                return True
            
            if '-' in rule.destination_port_range:
                start_port, end_port = map(int, rule.destination_port_range.split('-'))
                port_range = end_port - start_port
                return port_range > 100  # Consider ranges > 100 ports as overly broad
            else:
                return False
        
        except Exception:
            return False
    
    def _is_overly_broad_source(self, rule) -> bool:
        """Check if source address range is overly broad"""
        if not rule.source_address_prefix:
            return False
        
        try:
            if rule.source_address_prefix == '*':
                return True
            
            source_network = ipaddress.IPv4Network(rule.source_address_prefix, strict=False)
            return source_network.prefixlen < 24  # Consider /24 and broader as overly broad
        
        except Exception:
            return False
    
    def _check_overly_permissive_rules(self, nsg) -> List[Dict]:
        """Check for overly permissive rules in NSG"""
        issues = []
        
        try:
            # Count allow rules with internet sources
            internet_allow_rules = 0
            for rule in nsg.security_rules:
                if (rule.direction == 'Inbound' and 
                    rule.access == 'Allow' and 
                    self._is_internet_source(rule.source_address_prefix)):
                    internet_allow_rules += 1
            
            if internet_allow_rules > 5:  # Threshold for overly permissive
                issues.append({
                    'title': f"NSG {nsg.name} has too many internet-facing allow rules",
                    'severity': 'medium',
                    'description': f"NSG '{nsg.name}' has {internet_allow_rules} rules allowing traffic from internet",
                    'resource_id': nsg.id,
                    'resource_name': nsg.name,
                    'rule_count': internet_allow_rules,
                    'fix_suggestion': f"Review and consolidate internet-facing rules in NSG '{nsg.name}' to reduce attack surface"
                })
        
        except Exception as e:
            self.logger.error(f"Error checking permissive rules for NSG {nsg.name}: {e}")
        
        return issues
    
    def _check_missing_deny_rules(self, nsg) -> List[Dict]:
        """Check for missing deny rules"""
        issues = []
        
        try:
            # Check if there's a default deny rule
            has_default_deny = False
            for rule in nsg.security_rules:
                if (rule.direction == 'Inbound' and 
                    rule.access == 'Deny' and 
                    rule.priority == 4096):  # Default deny priority
                    has_default_deny = True
                    break
            
            if not has_default_deny:
                issues.append({
                    'title': f"NSG {nsg.name} missing default deny rule",
                    'severity': 'medium',
                    'description': f"NSG '{nsg.name}' does not have a default deny rule for inbound traffic",
                    'resource_id': nsg.id,
                    'resource_name': nsg.name,
                    'fix_suggestion': f"Add a default deny rule (priority 4096) to NSG '{nsg.name}' for inbound traffic"
                })
        
        except Exception as e:
            self.logger.error(f"Error checking deny rules for NSG {nsg.name}: {e}")
        
        return issues
