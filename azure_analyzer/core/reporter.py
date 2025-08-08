"""
Security Reporter - Generate reports and send alerts
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

import requests


class SecurityReporter:
    """Generate security reports and send alerts"""
    
    def __init__(self, output_dir: str = './reports', output_format: str = 'markdown'):
        self.output_dir = output_dir
        self.output_format = output_format
        self.logger = logging.getLogger(__name__)
        
        # Create output directory if it doesn't exist
        Path(output_dir).mkdir(parents=True, exist_ok=True)
    
    def generate_reports(self, scan_results: Dict[str, List[Dict]]) -> List[str]:
        """Generate reports in specified format(s)"""
        report_files = []
        
        if self.output_format == 'all':
            formats = ['json', 'markdown', 'html']
        else:
            formats = [self.output_format]
        
        for format_type in formats:
            if format_type == 'json':
                report_file = self._generate_json_report(scan_results)
            elif format_type == 'markdown':
                report_file = self._generate_markdown_report(scan_results)
            elif format_type == 'html':
                report_file = self._generate_html_report(scan_results)
            
            if report_file:
                report_files.append(report_file)
        
        return report_files
    
    def _generate_json_report(self, scan_results: Dict[str, List[Dict]]) -> str:
        """Generate JSON report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"security_scan_{timestamp}.json"
        filepath = os.path.join(self.output_dir, filename)
        
        report_data = {
            'scan_timestamp': datetime.now().isoformat(),
            'summary': self._generate_summary(scan_results),
            'issues': scan_results
        }
        
        with open(filepath, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        self.logger.info(f"JSON report saved to: {filepath}")
        return filepath
    
    def _generate_markdown_report(self, scan_results: Dict[str, List[Dict]]) -> str:
        """Generate Markdown report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"security_scan_{timestamp}.md"
        filepath = os.path.join(self.output_dir, filename)
        
        with open(filepath, 'w') as f:
            f.write(self._generate_markdown_content(scan_results))
        
        self.logger.info(f"Markdown report saved to: {filepath}")
        return filepath
    
    def _generate_html_report(self, scan_results: Dict[str, List[Dict]]) -> str:
        """Generate HTML report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"security_scan_{timestamp}.html"
        filepath = os.path.join(self.output_dir, filename)
        
        html_content = self._generate_html_content(scan_results)
        
        with open(filepath, 'w') as f:
            f.write(html_content)
        
        self.logger.info(f"HTML report saved to: {filepath}")
        return filepath
    
    def _generate_markdown_content(self, scan_results: Dict[str, List[Dict]]) -> str:
        """Generate Markdown content"""
        content = []
        
        # Header
        content.append("# Azure Security Scan Report")
        content.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        content.append("")
        
        # Summary
        summary = self._generate_summary(scan_results)
        content.append("## Summary")
        content.append(f"- **Total Issues:** {summary['total_issues']}")
        content.append(f"- **Critical Issues:** {summary['critical_issues']}")
        content.append(f"- **High Issues:** {summary['high_issues']}")
        content.append(f"- **Medium Issues:** {summary['medium_issues']}")
        content.append(f"- **Low Issues:** {summary['low_issues']}")
        content.append("")
        
        # Issues by category
        for resource_type, issues in scan_results.items():
            if issues:
                content.append(f"## {resource_type.upper()}")
                content.append(f"**Issues Found:** {len(issues)}")
                content.append("")
                
                for issue in issues:
                    severity_emoji = self._get_severity_emoji(issue['severity'])
                    content.append(f"### {severity_emoji} {issue['title']}")
                    content.append(f"**Severity:** {issue['severity'].upper()}")
                    content.append(f"**Resource:** {issue['resource_name']}")
                    content.append(f"**Description:** {issue['description']}")
                    content.append(f"**Fix Suggestion:** {issue['fix_suggestion']}")
                    content.append("")
        
        return "\n".join(content)
    
    def _generate_html_content(self, scan_results: Dict[str, List[Dict]]) -> str:
        """Generate HTML content"""
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Azure Security Scan Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background-color: #f0f0f0; padding: 20px; border-radius: 5px; }}
        .summary {{ background-color: #e8f4fd; padding: 15px; border-radius: 5px; margin: 20px 0; }}
        .issue {{ border-left: 4px solid #ddd; padding: 10px; margin: 10px 0; }}
        .critical {{ border-left-color: #d32f2f; }}
        .high {{ border-left-color: #f57c00; }}
        .medium {{ border-left-color: #fbc02d; }}
        .low {{ border-left-color: #388e3c; }}
        .severity {{ font-weight: bold; }}
        .resource {{ color: #666; }}
        .fix {{ background-color: #fff3cd; padding: 10px; border-radius: 3px; margin-top: 10px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Azure Security Scan Report</h1>
        <p><strong>Generated:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
"""
        
        # Summary
        summary = self._generate_summary(scan_results)
        html += f"""
    <div class="summary">
        <h2>Summary</h2>
        <p><strong>Total Issues:</strong> {summary['total_issues']}</p>
        <p><strong>Critical Issues:</strong> {summary['critical_issues']}</p>
        <p><strong>High Issues:</strong> {summary['high_issues']}</p>
        <p><strong>Medium Issues:</strong> {summary['medium_issues']}</p>
        <p><strong>Low Issues:</strong> {summary['low_issues']}</p>
    </div>
"""
        
        # Issues by category
        for resource_type, issues in scan_results.items():
            if issues:
                html += f"<h2>{resource_type.upper()}</h2>"
                html += f"<p><strong>Issues Found:</strong> {len(issues)}</p>"
                
                for issue in issues:
                    severity_class = issue['severity']
                    severity_emoji = self._get_severity_emoji(issue['severity'])
                    
                    html += f"""
    <div class="issue {severity_class}">
        <h3>{severity_emoji} {issue['title']}</h3>
        <p><span class="severity">Severity:</span> {issue['severity'].upper()}</p>
        <p><span class="resource">Resource:</span> {issue['resource_name']}</p>
        <p>{issue['description']}</p>
        <div class="fix">
            <strong>Fix Suggestion:</strong> {issue['fix_suggestion']}
        </div>
    </div>
"""
        
        html += """
</body>
</html>
"""
        return html
    
    def _generate_summary(self, scan_results: Dict[str, List[Dict]]) -> Dict:
        """Generate summary statistics"""
        total_issues = 0
        critical_issues = 0
        high_issues = 0
        medium_issues = 0
        low_issues = 0
        
        for issues in scan_results.values():
            total_issues += len(issues)
            for issue in issues:
                severity = issue['severity']
                if severity == 'critical':
                    critical_issues += 1
                elif severity == 'high':
                    high_issues += 1
                elif severity == 'medium':
                    medium_issues += 1
                elif severity == 'low':
                    low_issues += 1
        
        return {
            'total_issues': total_issues,
            'critical_issues': critical_issues,
            'high_issues': high_issues,
            'medium_issues': medium_issues,
            'low_issues': low_issues
        }
    
    def _get_severity_emoji(self, severity: str) -> str:
        """Get emoji for severity level"""
        emoji_map = {
            'critical': '🚨',
            'high': '⚠️',
            'medium': '⚡',
            'low': 'ℹ️'
        }
        return emoji_map.get(severity, '❓')
    
    def add_fix_suggestions(self, fix_suggestions: List[Dict]):
        """Add fix suggestions to reports"""
        # This method can be extended to include AI-generated fix suggestions
        pass
    
    def send_alerts(self, scan_results: Dict[str, List[Dict]], 
                   teams_webhook: Optional[str] = None, 
                   email: Optional[str] = None):
        """Send alerts via Teams or email"""
        summary = self._generate_summary(scan_results)
        
        if teams_webhook:
            self._send_teams_alert(scan_results, summary, teams_webhook)
        
        if email:
            self._send_email_alert(scan_results, summary, email)
    
    def _send_teams_alert(self, scan_results: Dict[str, List[Dict]], 
                          summary: Dict, webhook_url: str):
        """Send alert to Microsoft Teams"""
        try:
            # Create Teams message
            message = {
                "title": "Azure Security Scan Alert",
                "text": f"Security scan completed with {summary['total_issues']} issues found",
                "sections": [
                    {
                        "activityTitle": "Scan Summary",
                        "facts": [
                            {"name": "Total Issues", "value": str(summary['total_issues'])},
                            {"name": "Critical", "value": str(summary['critical_issues'])},
                            {"name": "High", "value": str(summary['high_issues'])},
                            {"name": "Medium", "value": str(summary['medium_issues'])},
                            {"name": "Low", "value": str(summary['low_issues'])}
                        ]
                    }
                ]
            }
            
            # Add critical issues if any
            critical_issues = []
            for resource_type, issues in scan_results.items():
                for issue in issues:
                    if issue['severity'] == 'critical':
                        critical_issues.append(f"{issue['title']} - {issue['resource_name']}")
            
            if critical_issues:
                message["sections"].append({
                    "activityTitle": "Critical Issues",
                    "text": "\n".join(critical_issues[:5])  # Limit to first 5
                })
            
            # Send to Teams
            response = requests.post(webhook_url, json=message)
            response.raise_for_status()
            
            self.logger.info("Teams alert sent successfully")
            
        except Exception as e:
            self.logger.error(f"Failed to send Teams alert: {e}")
    
    def _send_email_alert(self, scan_results: Dict[str, List[Dict]], 
                         summary: Dict, email: str):
        """Send alert via email"""
        # This would require email configuration
        # For now, just log the intent
        self.logger.info(f"Email alert would be sent to {email} with {summary['total_issues']} issues")
