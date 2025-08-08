#!/usr/bin/env python3
"""
Azure Secure Networking Analyzer
A lightweight tool to detect and fix misconfigured NSGs, firewalls, and public endpoints
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from azure_analyzer.core.scanner import AzureSecurityScanner
from azure_analyzer.core.reporter import SecurityReporter
from azure_analyzer.core.fixer import SecurityFixer
from azure_analyzer.utils.config import Config
from azure_analyzer.utils.logger import setup_logger


def main():
    """Main entry point for Azure Secure Networking Analyzer"""
    parser = argparse.ArgumentParser(
        description="Azure Secure Networking Analyzer - Detect and fix Azure network misconfigurations",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan current subscription
  python azure_secure_analyzer.py scan

  # Scan with custom output
  python azure_secure_analyzer.py scan --output json --output-dir ./reports

  # Generate fix suggestions
  python azure_secure_analyzer.py scan --suggest-fixes

  # Apply fixes (dry-run first)
  python azure_secure_analyzer.py fix --dry-run
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Scan command
    scan_parser = subparsers.add_parser('scan', help='Scan Azure resources for security issues')
    scan_parser.add_argument('--subscription-id', help='Azure subscription ID to scan')
    scan_parser.add_argument('--resource-group', help='Specific resource group to scan')
    scan_parser.add_argument('--output', choices=['json', 'markdown', 'html', 'all'], 
                           default='markdown', help='Output format')
    scan_parser.add_argument('--output-dir', default='./reports', help='Output directory')
    scan_parser.add_argument('--suggest-fixes', action='store_true', 
                           help='Generate fix suggestions using AI')
    scan_parser.add_argument('--teams-webhook', help='Microsoft Teams webhook URL for alerts')
    scan_parser.add_argument('--email', help='Email address for alerts')
    scan_parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    
    # Fix command
    fix_parser = subparsers.add_parser('fix', help='Apply security fixes')
    fix_parser.add_argument('--dry-run', action='store_true', 
                          help='Show what would be changed without applying')
    fix_parser.add_argument('--auto-approve', action='store_true', 
                          help='Automatically approve all changes')
    fix_parser.add_argument('--fix-file', help='JSON file with specific fixes to apply')
    
    # Config command
    config_parser = subparsers.add_parser('config', help='Manage configuration')
    config_parser.add_argument('--init', action='store_true', help='Initialize configuration')
    config_parser.add_argument('--show', action='store_true', help='Show current configuration')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(1)
    
    # Setup logging
    logger = setup_logger(verbose=getattr(args, 'verbose', False))
    
    try:
        if args.command == 'scan':
            run_scan(args, logger)
        elif args.command == 'fix':
            run_fix(args, logger)
        elif args.command == 'config':
            run_config(args, logger)
    except KeyboardInterrupt:
        logger.info("Operation cancelled by user")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Error: {e}")
        sys.exit(1)


def run_scan(args, logger):
    """Run security scan"""
    logger.info("Starting Azure Security Scan...")
    
    # Initialize scanner
    scanner = AzureSecurityScanner(
        subscription_id=args.subscription_id,
        resource_group=args.resource_group
    )
    
    # Run scan
    scan_results = scanner.scan_all()
    
    # Initialize reporter
    reporter = SecurityReporter(
        output_dir=args.output_dir,
        output_format=args.output
    )
    
    # Generate reports
    report_files = reporter.generate_reports(scan_results)
    
    # Generate fix suggestions if requested
    if args.suggest_fixes:
        fixer = SecurityFixer()
        fix_suggestions = fixer.generate_suggestions(scan_results)
        reporter.add_fix_suggestions(fix_suggestions)
    
    # Send alerts if configured
    if args.teams_webhook or args.email:
        reporter.send_alerts(scan_results, teams_webhook=args.teams_webhook, email=args.email)
    
    # Print summary
    print_summary(scan_results, logger)
    
    logger.info(f"Scan completed. Reports saved to: {args.output_dir}")


def run_fix(args, logger):
    """Apply security fixes"""
    logger.info("Starting Security Fix Application...")
    
    fixer = SecurityFixer()
    
    if args.fix_file:
        # Apply fixes from file
        fixer.apply_fixes_from_file(args.fix_file, dry_run=args.dry_run)
    else:
        # Generate and apply fixes
        logger.error("Fix command requires --fix-file or scan results")
        sys.exit(1)
    
    logger.info("Fix operation completed")


def run_config(args, logger):
    """Manage configuration"""
    config = Config()
    
    if args.init:
        config.initialize()
        logger.info("Configuration initialized")
    elif args.show:
        config.show()
    else:
        logger.error("Config command requires --init or --show")


def print_summary(scan_results, logger):
    """Print scan summary"""
    total_issues = sum(len(issues) for issues in scan_results.values())
    
    print("\n" + "="*60)
    print("SCAN SUMMARY")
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
