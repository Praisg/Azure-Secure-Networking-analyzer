#!/usr/bin/env python3
"""
Example: Using Azure Secure Networking Analyzer programmatically
"""

from azure_analyzer.core.scanner import AzureSecurityScanner
from azure_analyzer.core.reporter import SecurityReporter
from azure_analyzer.core.fixer import SecurityFixer
from azure_analyzer.utils.logger import setup_logger


def main():
    """Example usage of the Azure Secure Networking Analyzer"""
    
    # Setup logging
    logger = setup_logger(verbose=True)
    logger.info("Starting Azure Security Analysis Example")
    
    # Initialize scanner
    scanner = AzureSecurityScanner(
        subscription_id="your-subscription-id",  # Optional
        resource_group="your-resource-group"     # Optional
    )
    
    # Run comprehensive scan
    logger.info("Running security scan...")
    scan_results = scanner.scan_all()
    
    # Initialize reporter
    reporter = SecurityReporter(
        output_dir="./example_reports",
        output_format="all"  # Generate all formats
    )
    
    # Generate reports
    logger.info("Generating reports...")
    report_files = reporter.generate_reports(scan_results)
    
    # Generate fix suggestions
    logger.info("Generating fix suggestions...")
    fixer = SecurityFixer()
    fix_suggestions = fixer.generate_suggestions(scan_results)
    
    # Print summary
    total_issues = sum(len(issues) for issues in scan_results.values())
    logger.info(f"Scan completed. Found {total_issues} issues across all resource types.")
    
    # Print fix suggestions
    logger.info(f"Generated {len(fix_suggestions)} fix suggestions.")
    for suggestion in fix_suggestions[:3]:  # Show first 3
        logger.info(f"Fix for {suggestion['resource_name']}: {suggestion['issue_title']}")
    
    # Generate Terraform fixes
    terraform_config = fixer.generate_terraform_fixes(scan_results)
    with open("./example_reports/security_fixes.tf", "w") as f:
        f.write(terraform_config)
    
    logger.info("Example completed. Check ./example_reports/ for generated files.")


if __name__ == "__main__":
    main()
