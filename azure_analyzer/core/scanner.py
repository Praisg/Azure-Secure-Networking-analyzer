"""
Azure Security Scanner - Main scanning orchestration
"""

import logging
from typing import Dict, List, Optional
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.resource import ResourceManagementClient
from azure.identity import DefaultAzureCredential

from azure_analyzer.detectors.nsg_detector import NSGDetector
from azure_analyzer.detectors.public_ip_detector import PublicIPDetector
from azure_analyzer.detectors.firewall_detector import FirewallDetector
from azure_analyzer.detectors.route_detector import RouteDetector


class AzureSecurityScanner:
    """Main scanner class for Azure security analysis"""
    
    def __init__(self, subscription_id: Optional[str] = None, resource_group: Optional[str] = None):
        self.subscription_id = subscription_id
        self.resource_group = resource_group
        self.logger = logging.getLogger(__name__)
        
        # Initialize Azure clients
        self.credential = DefaultAzureCredential()
        self.network_client = None
        self.compute_client = None
        self.resource_client = None
        
        self._initialize_clients()
        
        # Initialize detectors
        self.nsg_detector = NSGDetector(self.network_client)
        self.public_ip_detector = PublicIPDetector(self.network_client)
        self.firewall_detector = FirewallDetector(self.network_client)
        self.route_detector = RouteDetector(self.network_client)
    
    def _initialize_clients(self):
        """Initialize Azure management clients"""
        try:
            if not self.subscription_id:
                # Get first available subscription
                from azure.mgmt.resource.subscriptions import SubscriptionClient
                subscription_client = SubscriptionClient(self.credential)
                subscriptions = list(subscription_client.subscriptions.list())
                if subscriptions:
                    self.subscription_id = subscriptions[0].subscription_id
                else:
                    raise Exception("No Azure subscriptions found")
            
            self.network_client = NetworkManagementClient(self.credential, self.subscription_id)
            self.compute_client = ComputeManagementClient(self.credential, self.subscription_id)
            self.resource_client = ResourceManagementClient(self.credential, self.subscription_id)
            
            self.logger.info(f"Initialized clients for subscription: {self.subscription_id}")
            
        except Exception as e:
            self.logger.error(f"Failed to initialize Azure clients: {e}")
            raise
    
    def scan_all(self) -> Dict[str, List[Dict]]:
        """Run comprehensive security scan of all Azure resources"""
        self.logger.info("Starting comprehensive Azure security scan...")
        
        scan_results = {
            'nsg': [],
            'public_ips': [],
            'firewalls': [],
            'route_tables': [],
            'vms': [],
            'load_balancers': []
        }
        
        try:
            # Scan NSGs
            self.logger.info("Scanning Network Security Groups...")
            scan_results['nsg'] = self.nsg_detector.scan(
                resource_group=self.resource_group
            )
            
            # Scan Public IPs
            self.logger.info("Scanning Public IP addresses...")
            scan_results['public_ips'] = self.public_ip_detector.scan(
                resource_group=self.resource_group
            )
            
            # Scan Firewalls
            self.logger.info("Scanning Azure Firewalls...")
            scan_results['firewalls'] = self.firewall_detector.scan(
                resource_group=self.resource_group
            )
            
            # Scan Route Tables
            self.logger.info("Scanning Route Tables...")
            scan_results['route_tables'] = self.route_detector.scan(
                resource_group=self.resource_group
            )
            
            # Scan VMs for network security issues
            self.logger.info("Scanning Virtual Machines...")
            scan_results['vms'] = self._scan_vms()
            
            # Scan Load Balancers
            self.logger.info("Scanning Load Balancers...")
            scan_results['load_balancers'] = self._scan_load_balancers()
            
        except Exception as e:
            self.logger.error(f"Error during scan: {e}")
            raise
        
        return scan_results
    
    def _scan_vms(self) -> List[Dict]:
        """Scan VMs for network security issues"""
        issues = []
        
        try:
            if self.resource_group:
                vms = self.compute_client.virtual_machines.list(self.resource_group)
            else:
                vms = self.compute_client.virtual_machines.list_all()
            
            for vm in vms:
                vm_issues = self._analyze_vm_security(vm)
                issues.extend(vm_issues)
                
        except Exception as e:
            self.logger.error(f"Error scanning VMs: {e}")
        
        return issues
    
    def _analyze_vm_security(self, vm) -> List[Dict]:
        """Analyze security configuration of a single VM"""
        issues = []
        
        try:
            # Check if VM has public IP
            if hasattr(vm, 'network_profile') and vm.network_profile.network_interfaces:
                for nic_ref in vm.network_profile.network_interfaces:
                    nic_name = nic_ref.id.split('/')[-1]
                    resource_group = nic_ref.id.split('/')[4]
                    
                    # Get NIC details
                    nic = self.network_client.network_interfaces.get(resource_group, nic_name)
                    
                    # Check for public IP
                    if nic.ip_configurations:
                        for ip_config in nic.ip_configurations:
                            if ip_config.public_ip_address:
                                issues.append({
                                    'title': f"VM {vm.name} has public IP",
                                    'severity': 'high',
                                    'description': f"VM {vm.name} has a public IP address which may expose it to the internet",
                                    'resource_id': vm.id,
                                    'resource_name': vm.name,
                                    'fix_suggestion': f"Consider removing public IP from VM {vm.name} or restrict access with NSG rules"
                                })
                    
                    # Check NSG configuration
                    if nic.network_security_group:
                        # NSG analysis is handled by NSGDetector
                        pass
                    else:
                        issues.append({
                            'title': f"VM {vm.name} has no NSG attached",
                            'severity': 'medium',
                            'description': f"VM {vm.name} has no Network Security Group attached to its network interface",
                            'resource_id': vm.id,
                            'resource_name': vm.name,
                            'fix_suggestion': f"Attach an NSG to VM {vm.name} with appropriate security rules"
                        })
        
        except Exception as e:
            self.logger.error(f"Error analyzing VM {vm.name}: {e}")
        
        return issues
    
    def _scan_load_balancers(self) -> List[Dict]:
        """Scan Load Balancers for security issues"""
        issues = []
        
        try:
            if self.resource_group:
                lbs = self.network_client.load_balancers.list(self.resource_group)
            else:
                lbs = self.network_client.load_balancers.list_all()
            
            for lb in lbs:
                lb_issues = self._analyze_load_balancer_security(lb)
                issues.extend(lb_issues)
                
        except Exception as e:
            self.logger.error(f"Error scanning Load Balancers: {e}")
        
        return issues
    
    def _analyze_load_balancer_security(self, lb) -> List[Dict]:
        """Analyze security configuration of a Load Balancer"""
        issues = []
        
        try:
            # Check for public IP
            if lb.frontend_ip_configurations:
                for frontend in lb.frontend_ip_configurations:
                    if frontend.public_ip_address:
                        # Check if it's exposed to internet
                        if frontend.subnet is None:  # Internet-facing
                            issues.append({
                                'title': f"Load Balancer {lb.name} is internet-facing",
                                'severity': 'high',
                                'description': f"Load Balancer {lb.name} has a public IP and is exposed to the internet",
                                'resource_id': lb.id,
                                'resource_name': lb.name,
                                'fix_suggestion': f"Review Load Balancer {lb.name} security rules and consider using private endpoints"
                            })
            
            # Check backend pool security
            if lb.backend_address_pools:
                for pool in lb.backend_address_pools:
                    if pool.load_balancer_backend_addresses:
                        for backend in pool.load_balancer_backend_addresses:
                            if hasattr(backend, 'ip_address') and backend.ip_address:
                                # Check if backend is in private subnet
                                pass  # Additional checks can be added here
        
        except Exception as e:
            self.logger.error(f"Error analyzing Load Balancer {lb.name}: {e}")
        
        return issues
