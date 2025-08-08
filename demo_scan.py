#!/usr/bin/env python3
"""
Demo script for Azure Secure Networking Analyzer
Shows the tool's functionality without requiring Azure authentication
"""

import json
from datetime import datetime
from azure_analyzer.core.reporter import SecurityReporter
from azure_analyzer.core.fixer import SecurityFixer


def create_demo_scan_results():
    """Create demo scan results to show the tool's capabilities"""
    
    return {
        'nsg': [
            {
                'title': 'NSG production-nsg allows internet access to critical port(s)',
                'severity': 'critical',
                'description': 'Rule "allow-ssh" in NSG "production-nsg" allows inbound traffic from internet to critical port(s): 22',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Network/networkSecurityGroups/production-nsg',
                'resource_name': 'production-nsg',
                'rule_name': 'allow-ssh',
                'ports': '22',
                'protocol': 'TCP',
                'fix_suggestion': 'Restrict access to port 22 from specific IP ranges only, not from internet (0.0.0.0/0)'
            },
            {
                'title': 'NSG production-nsg has overly broad port range',
                'severity': 'high',
                'description': 'Rule "allow-web" in NSG "production-nsg" allows traffic to a broad port range: 80-443',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Network/networkSecurityGroups/production-nsg',
                'resource_name': 'production-nsg',
                'rule_name': 'allow-web',
                'ports': '80-443',
                'fix_suggestion': 'Restrict port range in rule "allow-web" to specific required ports only'
            },
            {
                'title': 'NSG production-nsg missing default deny rule',
                'severity': 'medium',
                'description': 'NSG "production-nsg" does not have a default deny rule for inbound traffic',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Network/networkSecurityGroups/production-nsg',
                'resource_name': 'production-nsg',
                'fix_suggestion': 'Add a default deny rule (priority 4096) to NSG "production-nsg" for inbound traffic'
            }
        ],
        'public_ips': [
            {
                'title': 'Public IP attached to sensitive resource',
                'severity': 'high',
                'description': 'Public IP "web-server-ip" is attached to a sensitive resource type: Microsoft.Compute/virtualMachines',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Network/publicIPAddresses/web-server-ip',
                'resource_name': 'web-server-ip',
                'attached_resource': 'Microsoft.Compute/virtualMachines',
                'fix_suggestion': 'Consider removing public IP from Microsoft.Compute/virtualMachines or use private endpoints instead'
            },
            {
                'title': 'Unused Public IP detected',
                'severity': 'medium',
                'description': 'Public IP "unused-ip" is not attached to any resource',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Network/publicIPAddresses/unused-ip',
                'resource_name': 'unused-ip',
                'fix_suggestion': 'Remove unused Public IP "unused-ip" to reduce costs and attack surface'
            }
        ],
        'firewalls': [
            {
                'title': 'Azure Firewall production-firewall has no policy',
                'severity': 'high',
                'description': 'Azure Firewall "production-firewall" is not associated with any firewall policy',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Network/azureFirewalls/production-firewall',
                'resource_name': 'production-firewall',
                'fix_suggestion': 'Create and associate a firewall policy with Azure Firewall "production-firewall"'
            }
        ],
        'route_tables': [
            {
                'title': 'Route bypasses firewall',
                'severity': 'high',
                'description': 'Route "bypass-route" in Route Table "main-routes" routes traffic through Virtual Network Gateway, bypassing firewall',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Network/routeTables/main-routes',
                'resource_name': 'main-routes',
                'route_name': 'bypass-route',
                'next_hop': 'VirtualNetworkGateway',
                'fix_suggestion': 'Review route "bypass-route" to ensure it does not bypass security controls'
            }
        ],
        'vms': [
            {
                'title': 'VM web-server has public IP',
                'severity': 'high',
                'description': 'VM "web-server" has a public IP address which may expose it to the internet',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Compute/virtualMachines/web-server',
                'resource_name': 'web-server',
                'fix_suggestion': 'Consider removing public IP from VM web-server or restrict access with NSG rules'
            },
            {
                'title': 'VM db-server has no NSG attached',
                'severity': 'medium',
                'description': 'VM "db-server" has no Network Security Group attached to its network interface',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Compute/virtualMachines/db-server',
                'resource_name': 'db-server',
                'fix_suggestion': 'Attach an NSG to VM db-server with appropriate security rules'
            }
        ],
        'load_balancers': [
            {
                'title': 'Load Balancer web-lb is internet-facing',
                'severity': 'high',
                'description': 'Load Balancer "web-lb" has a public IP and is exposed to the internet',
                'resource_id': '/subscriptions/123/resourceGroups/prod-rg/providers/Microsoft.Network/loadBalancers/web-lb',
                'resource_name': 'web-lb',
                'fix_suggestion': 'Review Load Balancer web-lb security rules and consider using private endpoints'
            }
        ]
    }


def main():
    """Run demo scan with sample data"""
    
    print("🔒 Azure Secure Networking Analyzer - Demo Mode")
    print("=" * 60)
    print("This demo shows the tool's capabilities using sample data.")
    print("In a real environment, this would scan your actual Azure resources.\n")
    
    # Create demo scan results
    scan_results = create_demo_scan_results()
    
    # Initialize reporter
    reporter = SecurityReporter(
        output_dir="./demo_reports",
        output_format="all"  # Generate all formats
    )
    
    # Generate reports
    print("📊 Generating reports...")
    report_files = reporter.generate_reports(scan_results)
    
    # Generate fix suggestions
    print("🔧 Generating fix suggestions...")
    fixer = SecurityFixer()
    fix_suggestions = fixer.generate_suggestions(scan_results)
    
    # Print summary
    total_issues = sum(len(issues) for issues in scan_results.values())
    print(f"\n✅ Demo completed successfully!")
    print(f"📈 Found {total_issues} security issues across all resource types")
    print(f"📄 Generated {len(report_files)} report files")
    print(f"🔧 Generated {len(fix_suggestions)} fix suggestions")
    
    # Show report files
    print(f"\n📁 Reports saved to:")
    for file in report_files:
        print(f"   - {file}")
    
    # Show sample issues
    print(f"\n🚨 Sample Issues Found:")
    for resource_type, issues in scan_results.items():
        if issues:
            print(f"\n{resource_type.upper()}:")
            for issue in issues[:2]:  # Show first 2 issues per type
                severity_emoji = reporter._get_severity_emoji(issue['severity'])
                print(f"  {severity_emoji} {issue['title']}")
    
    # Generate Terraform fixes
    terraform_config = fixer.generate_terraform_fixes(scan_results)
    with open("./demo_reports/security_fixes.tf", "w") as f:
        f.write(terraform_config)
    
    print(f"\n🔧 Terraform fixes saved to: ./demo_reports/security_fixes.tf")
    
    print(f"\n💡 To use with real Azure resources:")
    print(f"   1. Install Azure CLI: https://docs.microsoft.com/en-us/cli/azure/install-azure-cli")
    print(f"   2. Run: az login")
    print(f"   3. Run: python3 azure_secure_analyzer.py scan")
    
    print(f"\n📖 For more information, see README_Azure_Analyzer.md")


if __name__ == "__main__":
    main()
