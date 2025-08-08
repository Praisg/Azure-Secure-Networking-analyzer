"""
Security Fixer - Generate and apply security fixes
"""

import json
import logging
from typing import Dict, List, Optional


class SecurityFixer:
    """Generate and apply security fixes"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    def generate_suggestions(self, scan_results: Dict[str, List[Dict]]) -> List[Dict]:
        """Generate fix suggestions based on scan results"""
        suggestions = []
        
        for resource_type, issues in scan_results.items():
            for issue in issues:
                suggestion = self._generate_fix_suggestion(issue, resource_type)
                if suggestion:
                    suggestions.append(suggestion)
        
        return suggestions
    
    def _generate_fix_suggestion(self, issue: Dict, resource_type: str) -> Optional[Dict]:
        """Generate a fix suggestion for a specific issue"""
        try:
            base_suggestion = {
                'issue_id': f"{resource_type}_{issue['resource_name']}_{issue['title'].replace(' ', '_')}",
                'resource_type': resource_type,
                'resource_name': issue['resource_name'],
                'issue_title': issue['title'],
                'severity': issue['severity'],
                'description': issue['description'],
                'current_fix_suggestion': issue['fix_suggestion'],
                'automated_fix_available': False,
                'manual_steps': []
            }
            
            # Generate specific fix suggestions based on issue type
            if resource_type == 'nsg':
                base_suggestion.update(self._generate_nsg_fix(issue))
            elif resource_type == 'public_ips':
                base_suggestion.update(self._generate_public_ip_fix(issue))
            elif resource_type == 'firewalls':
                base_suggestion.update(self._generate_firewall_fix(issue))
            elif resource_type == 'route_tables':
                base_suggestion.update(self._generate_route_fix(issue))
            elif resource_type == 'vms':
                base_suggestion.update(self._generate_vm_fix(issue))
            
            return base_suggestion
            
        except Exception as e:
            self.logger.error(f"Error generating fix suggestion: {e}")
            return None
    
    def _generate_nsg_fix(self, issue: Dict) -> Dict:
        """Generate NSG-specific fix suggestions"""
        fix_details = {
            'automated_fix_available': True,
            'manual_steps': []
        }
        
        if 'critical port' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Identify the specific NSG rule allowing critical port access",
                "2. Modify the rule to restrict source address prefix to specific IP ranges",
                "3. Consider using Azure Bastion for secure access instead of direct port access",
                "4. Review if the service actually needs internet access"
            ]
        elif 'overly broad' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Review the NSG rule with broad port range",
                "2. Restrict the port range to only necessary ports",
                "3. Consider if the rule is needed at all",
                "4. Test connectivity after changes"
            ]
        elif 'missing default deny' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Add a default deny rule with priority 4096",
                "2. Ensure all necessary allow rules have higher priority (lower numbers)",
                "3. Test that legitimate traffic still works",
                "4. Monitor for any connectivity issues"
            ]
        
        return fix_details
    
    def _generate_public_ip_fix(self, issue: Dict) -> Dict:
        """Generate Public IP-specific fix suggestions"""
        fix_details = {
            'automated_fix_available': True,
            'manual_steps': []
        }
        
        if 'sensitive resource' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Review if the resource actually needs public IP",
                "2. Consider using Private Endpoints for database services",
                "3. Use Azure Bastion for VM access instead of public IP",
                "4. Implement proper NSG rules if public IP is required"
            ]
        elif 'unused' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Verify the Public IP is truly unused",
                "2. Remove the unused Public IP to reduce costs",
                "3. Update any references to the removed IP"
            ]
        
        return fix_details
    
    def _generate_firewall_fix(self, issue: Dict) -> Dict:
        """Generate Firewall-specific fix suggestions"""
        fix_details = {
            'automated_fix_available': False,
            'manual_steps': []
        }
        
        if 'no policy' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Create a new Firewall Policy",
                "2. Configure appropriate rule collections",
                "3. Associate the policy with the Azure Firewall",
                "4. Test firewall functionality"
            ]
        
        return fix_details
    
    def _generate_route_fix(self, issue: Dict) -> Dict:
        """Generate Route-specific fix suggestions"""
        fix_details = {
            'automated_fix_available': False,
            'manual_steps': []
        }
        
        if 'bypasses firewall' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Review if the route is necessary",
                "2. Consider routing through Azure Firewall instead",
                "3. Update route to use Virtual Appliance (Firewall) as next hop",
                "4. Test connectivity after changes"
            ]
        elif 'direct internet access' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Review if direct internet access is required",
                "2. Consider routing through Azure Firewall for security",
                "3. Update route to use Firewall as next hop",
                "4. Configure appropriate firewall rules"
            ]
        
        return fix_details
    
    def _generate_vm_fix(self, issue: Dict) -> Dict:
        """Generate VM-specific fix suggestions"""
        fix_details = {
            'automated_fix_available': True,
            'manual_steps': []
        }
        
        if 'public ip' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Review if VM needs public IP",
                "2. Use Azure Bastion for secure access instead",
                "3. Remove public IP from VM if not needed",
                "4. Ensure proper NSG rules if public access is required"
            ]
        elif 'no nsg' in issue['title'].lower():
            fix_details['manual_steps'] = [
                "1. Create or identify appropriate NSG",
                "2. Attach NSG to VM's network interface",
                "3. Configure NSG rules for required access",
                "4. Test connectivity after NSG attachment"
            ]
        
        return fix_details
    
    def apply_fixes_from_file(self, fix_file: str, dry_run: bool = True) -> Dict:
        """Apply fixes from a JSON file"""
        try:
            with open(fix_file, 'r') as f:
                fixes = json.load(f)
            
            results = {
                'applied': [],
                'skipped': [],
                'failed': [],
                'dry_run': dry_run
            }
            
            for fix in fixes:
                if dry_run:
                    self.logger.info(f"DRY RUN: Would apply fix for {fix.get('resource_name', 'Unknown')}")
                    results['applied'].append(fix)
                else:
                    success = self._apply_single_fix(fix)
                    if success:
                        results['applied'].append(fix)
                    else:
                        results['failed'].append(fix)
            
            return results
            
        except Exception as e:
            self.logger.error(f"Error applying fixes from file: {e}")
            return {'error': str(e)}
    
    def _apply_single_fix(self, fix: Dict) -> bool:
        """Apply a single fix"""
        try:
            # This would contain the actual Azure SDK calls to apply fixes
            # For now, just log the intent
            self.logger.info(f"Applying fix for {fix.get('resource_name', 'Unknown')}")
            return True
        except Exception as e:
            self.logger.error(f"Failed to apply fix: {e}")
            return False
    
    def generate_terraform_fixes(self, scan_results: Dict[str, List[Dict]]) -> str:
        """Generate Terraform configuration to fix issues"""
        terraform_config = []
        
        terraform_config.append('# Azure Security Fixes - Generated by Azure Secure Networking Analyzer')
        terraform_config.append('')
        
        for resource_type, issues in scan_results.items():
            if resource_type == 'nsg':
                terraform_config.extend(self._generate_nsg_terraform(issues))
            elif resource_type == 'public_ips':
                terraform_config.extend(self._generate_public_ip_terraform(issues))
        
        return '\n'.join(terraform_config)
    
    def _generate_nsg_terraform(self, issues: List[Dict]) -> List[str]:
        """Generate Terraform for NSG fixes"""
        config = []
        
        for issue in issues:
            if 'critical port' in issue['title'].lower():
                config.append(f'''
# Fix for {issue['resource_name']} - {issue['title']}
resource "azurerm_network_security_rule" "{issue['resource_name']}_restrict_critical_port" {{
  name                        = "restrict-critical-port"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "{issue.get('ports', '22,3389')}"
  source_address_prefix       = "0.0.0.0/0"
  destination_address_prefix  = "*"
  resource_group_name         = "your-resource-group"
  network_security_group_name = "{issue['resource_name']}"
}}
''')
        
        return config
    
    def _generate_public_ip_terraform(self, issues: List[Dict]) -> List[str]:
        """Generate Terraform for Public IP fixes"""
        config = []
        
        for issue in issues:
            if 'unused' in issue['title'].lower():
                config.append(f'''
# Remove unused Public IP {issue['resource_name']}
# Note: This will destroy the resource - ensure it's truly unused
resource "azurerm_public_ip" "{issue['resource_name']}" {{
  # This resource should be removed if unused
  # Uncomment the following lines to remove it
  # count = 0  # This will prevent creation
}}
''')
        
        return config
