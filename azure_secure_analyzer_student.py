#!/usr/bin/env python3
"""
Azure Secure Networking Analyzer - Student Edition
Modified for Azure for Students Starter subscription limitations
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from azure_analyzer.core.reporter import SecurityReporter
from azure_analyzer.core.fixer import SecurityFixer
from azure_analyzer.utils.config import Config
from azure_analyzer.utils.logger import setup_logger


def main():
    """Main entry point for Azure Secure Networking Analyzer - Student Edition"""
    parser = argparse.ArgumentParser(
        description="Azure Secure Networking Analyzer - Student Edition - Works with limited subscription permissions",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run demo scan (works without Azure resources)
  python azure_secure_analyzer_student.py demo

  # Check subscription permissions
  python azure_secure_analyzer_student.py check-permissions

  # Create test resources (if you want to test with real resources)
  python azure_secure_analyzer_student.py create-test-resources
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Demo command
    demo_parser = subparsers.add_parser('demo', help='Run demo scan with sample data')
    demo_parser.add_argument('--output', choices=['json', 'markdown', 'html', 'all'], 
                           default='markdown', help='Output format')
    demo_parser.add_argument('--output-dir', default='./student_reports', help='Output directory')
    demo_parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    
    # Check permissions command
    check_parser = subparsers.add_parser('check-permissions', help='Check what Azure resources you can access')
    check_parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    
    # Create test resources command
    create_parser = subparsers.add_parser('create-test-resources', help='Create test resources for demonstration')
    create_parser.add_argument('--resource-group', default='student-test-rg', help='Resource group name')
    create_parser.add_argument('--location', default='eastus', help='Azure region')
    create_parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(1)
    
    # Setup logging
    logger = setup_logger(verbose=getattr(args, 'verbose', False))
    
    try:
        if args.command == 'demo':
            run_demo(args, logger)
        elif args.command == 'check-permissions':
            check_permissions(args, logger)
        elif args.command == 'create-test-resources':
            create_test_resources(args, logger)
    except KeyboardInterrupt:
        logger.info("Operation cancelled by user")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Error: {e}")
        sys.exit(1)


def run_demo(args, logger):
    """Run demo scan with sample data"""
    logger.info("Running Azure Security Analyzer Demo (Student Edition)")
    
    # Create sample scan results
    scan_results = create_student_demo_data()
    
    # Initialize reporter
    reporter = SecurityReporter(
        output_dir=args.output_dir,
        output_format=args.output
    )
    
    # Generate reports
    report_files = reporter.generate_reports(scan_results)
    
    # Generate fix suggestions
    fixer = SecurityFixer()
    fix_suggestions = fixer.generate_suggestions(scan_results)
    
    # Print summary
    print_summary(scan_results, logger)
    
    logger.info(f"Demo completed. Reports saved to: {args.output_dir}")


def create_student_demo_data():
    """Create demo data appropriate for student subscription"""
    return {
        'subscription_info': [
            {
                'title': 'Student Subscription Limitations',
                'severity': 'info',
                'description': 'Your Azure for Students Starter subscription has limited access to network resources',
                'resource_name': 'subscription-limitations',
                'fix_suggestion': 'Consider upgrading to a full Azure subscription for complete network security analysis'
            }
        ],
        'web_apps': [
            {
                'title': 'Web App exposed to internet',
                'severity': 'high',
                'description': 'Web App "student-webapp" is accessible from the internet without proper security',
                'resource_name': 'student-webapp',
                'fix_suggestion': 'Configure authentication and HTTPS for the web app'
            }
        ],
        'sql_databases': [
            {
                'title': 'SQL Database without firewall rules',
                'severity': 'critical',
                'description': 'SQL Database "student-db" allows connections from any IP address',
                'resource_name': 'student-db',
                'fix_suggestion': 'Configure firewall rules to restrict access to specific IP ranges'
            }
        ],
        'general_security': [
            {
                'title': 'No resource locks configured',
                'severity': 'medium',
                'description': 'No resource locks are configured to prevent accidental deletion',
                'resource_name': 'resource-protection',
                'fix_suggestion': 'Add resource locks to critical resources'
            },
            {
                'title': 'No tags configured',
                'severity': 'low',
                'description': 'Resources are not tagged for cost management and organization',
                'resource_name': 'resource-tags',
                'fix_suggestion': 'Add appropriate tags to all resources'
            }
        ]
    }


def check_permissions(args, logger):
    """Check what Azure resources the user can access"""
    logger.info("Checking Azure subscription permissions...")
    
    try:
        import subprocess
        
        # Check subscription info
        result = subprocess.run(['az', 'account', 'show'], capture_output=True, text=True)
        if result.returncode == 0:
            account_info = json.loads(result.stdout)
            print(f"✅ Authenticated to: {account_info['name']}")
            print(f"📋 Subscription ID: {account_info['id']}")
            print(f"👤 User: {account_info['user']['name']}")
        
        # Check available providers
        result = subprocess.run(['az', 'provider', 'list', '--output', 'json'], capture_output=True, text=True)
        if result.returncode == 0:
            providers = json.loads(result.stdout)
            print(f"\n📦 Available Azure Providers:")
            for provider in providers:
                if provider['registrationState'] == 'Registered':
                    print(f"   ✅ {provider['namespace']}")
                else:
                    print(f"   ❌ {provider['namespace']} (Not Registered)")
        
        # Check resource groups
        result = subprocess.run(['az', 'group', 'list', '--output', 'json'], capture_output=True, text=True)
        if result.returncode == 0:
            groups = json.loads(result.stdout)
            print(f"\n📁 Resource Groups: {len(groups)} found")
            for group in groups:
                print(f"   📂 {group['name']} ({group['location']})")
        
        # Check resources
        result = subprocess.run(['az', 'resource', 'list', '--output', 'json'], capture_output=True, text=True)
        if result.returncode == 0:
            resources = json.loads(result.stdout)
            print(f"\n🔧 Resources: {len(resources)} found")
            for resource in resources:
                print(f"   🔧 {resource['type']} - {resource['name']}")
        
        print(f"\n💡 Student Subscription Limitations:")
        print(f"   • Limited to specific Azure services")
        print(f"   • No access to Microsoft.Network resources (NSGs, Public IPs)")
        print(f"   • No access to Microsoft.Compute resources (VMs)")
        print(f"   • Focus on Web Apps, SQL Databases, and other allowed services")
        
    except Exception as e:
        logger.error(f"Error checking permissions: {e}")


def create_test_resources(args, logger):
    """Create test resources for demonstration"""
    logger.info("Creating test resources for demonstration...")
    
    try:
        import subprocess
        
        # Create resource group
        print("📁 Creating resource group...")
        result = subprocess.run([
            'az', 'group', 'create',
            '--name', args.resource_group,
            '--location', args.location
        ], capture_output=True, text=True)
        
        if result.returncode == 0:
            print("✅ Resource group created successfully")
        else:
            print(f"❌ Failed to create resource group: {result.stderr}")
            return
        
        # Create App Service Plan
        print("📋 Creating App Service Plan...")
        result = subprocess.run([
            'az', 'appservice', 'plan', 'create',
            '--name', 'student-plan',
            '--resource-group', args.resource_group,
            '--location', args.location,
            '--sku', 'F1',
            '--is-linux'
        ], capture_output=True, text=True)
        
        if result.returncode == 0:
            print("✅ App Service Plan created successfully")
        else:
            print(f"⚠️  App Service Plan creation failed: {result.stderr}")
        
        # Create Web App
        print("🌐 Creating Web App...")
        result = subprocess.run([
            'az', 'webapp', 'create',
            '--name', 'student-webapp',
            '--resource-group', args.resource_group,
            '--plan', 'student-plan',
            '--runtime', 'node|18-lts'
        ], capture_output=True, text=True)
        
        if result.returncode == 0:
            print("✅ Web App created successfully")
            print(f"🌐 Web App URL: https://student-webapp.azurewebsites.net")
        else:
            print(f"⚠️  Web App creation failed: {result.stderr}")
        
        print(f"\n🎉 Test resources created in resource group: {args.resource_group}")
        print(f"💡 You can now run security analysis on these resources")
        
    except Exception as e:
        logger.error(f"Error creating test resources: {e}")


def print_summary(scan_results, logger):
    """Print scan summary"""
    total_issues = sum(len(issues) for issues in scan_results.values())
    
    print("\n" + "="*60)
    print("STUDENT EDITION SCAN SUMMARY")
    print("="*60)
    
    for resource_type, issues in scan_results.items():
        if issues:
            print(f"\n{resource_type.upper()}: {len(issues)} issues found")
            for issue in issues[:3]:  # Show first 3 issues
                print(f"  - {issue['title']}")
            if len(issues) > 3:
                print(f"  ... and {len(issues) - 3} more")
    
    if total_issues == 0:
        print("\n✅ No security issues found!")
    else:
        print(f"\n🚨 Total issues found: {total_issues}")
        print("Check the generated reports for detailed information and fix suggestions.")
    
    print("="*60)


if __name__ == '__main__':
    main()
