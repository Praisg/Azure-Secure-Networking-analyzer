# Azure Secure Networking Analyzer 🔒

A lightweight tool to detect and fix misconfigured NSGs, firewalls, and public endpoints in Azure environments.

## 🧠 Problem It Solves

Many organizations accidentally misconfigure their Azure network components, such as:
- **Open ports (22/3389) to the public internet**
- **Unprotected resources with public IPs**
- **Overly permissive NSGs**
- **Route table and firewall conflicts**

These can lead to security vulnerabilities, outages, and compliance failures — often not detected until it's too late.

## 💡 What The Tool Does

### 🔍 **Scans Azure Network Configurations**
- **NSGs** (Network Security Groups)
- **Public IPs** and their attachments
- **Azure Firewalls** and policies
- **User Defined Routes (UDRs)**
- **Virtual Machines** with network security issues
- **Load Balancers** with public exposure

### 🚨 **Detects Security Misconfigurations**
- **Inbound traffic allowed from 0.0.0.0/0 on critical ports**
- **NSGs applied to subnets but not to NICs**
- **Public IPs attached to sensitive resources**
- **Conflicting or missing UDRs**
- **VMs with public IPs and no NSG protection**
- **Overly permissive firewall rules**

### 🧠 **Generates Fix Suggestions**
- **Manual step-by-step instructions**
- **Terraform configuration snippets**
- **AI-powered fix recommendations** (optional)
- **Risk assessment and prioritization**

### 📤 **Outputs Reports In Multiple Formats**
- **JSON** (machine-readable)
- **Markdown** (human-readable)
- **HTML** (web-friendly with styling)

### 📣 **Integrates With Alert Systems**
- **Microsoft Teams** webhook notifications
- **Email alerts** (configurable)
- **Custom webhook support**

## 🚀 Quick Start

### Prerequisites
- Python 3.8+
- Azure CLI installed and authenticated
- Appropriate Azure permissions (Reader role minimum)

### Installation

```bash
# Clone the repository
git clone <repository-url>
cd Azure-Secure-Networking-analyzer

# Install dependencies
pip install -r requirements_azure_analyzer.txt

# Initialize configuration (optional)
python azure_secure_analyzer.py config --init
```

### Basic Usage

```bash
# Scan current subscription
python azure_secure_analyzer.py scan

# Scan specific resource group
python azure_secure_analyzer.py scan --resource-group my-rg

# Generate fix suggestions
python azure_secure_analyzer.py scan --suggest-fixes

# Output in different formats
python azure_secure_analyzer.py scan --output json
python azure_secure_analyzer.py scan --output html
python azure_secure_analyzer.py scan --output all

# Send alerts to Teams
python azure_secure_analyzer.py scan --teams-webhook "https://your-webhook-url"
```

## 📋 Detailed Usage

### Scan Command Options

```bash
python azure_secure_analyzer.py scan [OPTIONS]

Options:
  --subscription-id TEXT    Azure subscription ID to scan
  --resource-group TEXT     Specific resource group to scan
  --output [json|markdown|html|all]  Output format (default: markdown)
  --output-dir PATH        Output directory (default: ./reports)
  --suggest-fixes          Generate fix suggestions using AI
  --teams-webhook TEXT     Microsoft Teams webhook URL for alerts
  --email TEXT             Email address for alerts
  --verbose, -v            Verbose output
```

### Fix Command Options

```bash
python azure_secure_analyzer.py fix [OPTIONS]

Options:
  --dry-run                Show what would be changed without applying
  --auto-approve          Automatically approve all changes
  --fix-file PATH         JSON file with specific fixes to apply
```

### Configuration Management

```bash
# Initialize configuration
python azure_secure_analyzer.py config --init

# Show current configuration
python azure_secure_analyzer.py config --show
```

## 📊 Sample Output

### Console Summary
```
============================================================
SCAN SUMMARY
============================================================

NSG: 3 issues found
  - 🚨 NSG production-nsg allows internet access to critical port(s)
  - ⚡ NSG production-nsg has overly broad port range
  - ⚡ NSG production-nsg missing default deny rule

PUBLIC_IPS: 2 issues found
  - ⚡ Public IP attached to sensitive resource
  - ℹ️ Unused Public IP detected

VMS: 1 issues found
  - ⚡ VM web-server has public IP

🚨 Total issues found: 6
Check the generated reports for detailed information and fix suggestions.
============================================================
```

### Markdown Report
```markdown
# Azure Security Scan Report
**Generated:** 2024-01-15 14:30:25

## Summary
- **Total Issues:** 6
- **Critical Issues:** 1
- **High Issues:** 2
- **Medium Issues:** 3
- **Low Issues:** 0

## NSG
**Issues Found:** 3

### 🚨 NSG production-nsg allows internet access to critical port(s)
**Severity:** CRITICAL
**Resource:** production-nsg
**Description:** Rule 'allow-ssh' in NSG 'production-nsg' allows inbound traffic from internet to critical port(s): 22
**Fix Suggestion:** Restrict access to port 22 from specific IP ranges only, not from internet (0.0.0.0/0)
```

## 🔧 Configuration

The tool uses a JSON configuration file (`azure_analyzer_config.json`) for settings:

```json
{
  "azure": {
    "subscription_id": null,
    "resource_group": null,
    "use_managed_identity": true
  },
  "scanning": {
    "critical_ports": [22, 23, 3389, 1433, 3306, 5432, 6379, 27017, 9200, 5601],
    "max_issues_per_resource": 50,
    "include_low_severity": true
  },
  "reporting": {
    "default_output_format": "markdown",
    "default_output_dir": "./reports",
    "include_fix_suggestions": true
  },
  "alerts": {
    "teams_webhook_url": null,
    "email_recipients": [],
    "alert_on_critical_only": false
  },
  "fixes": {
    "auto_apply": false,
    "require_confirmation": true,
    "backup_before_fix": true
  }
}
```

## 🛡️ Security Features

### Detection Capabilities
- **Critical Port Exposure**: Identifies NSG rules allowing SSH (22), RDP (3389), and other critical ports from internet
- **Public IP Analysis**: Finds resources with unnecessary public IPs
- **Firewall Policy Review**: Checks Azure Firewall configurations
- **Route Table Security**: Analyzes UDRs for security bypasses
- **VM Security**: Identifies VMs without proper network protection

### Fix Suggestions
- **NSG Rule Optimization**: Suggests specific rule modifications
- **Public IP Removal**: Identifies unused or unnecessary public IPs
- **Firewall Policy Creation**: Guides through firewall policy setup
- **Route Table Updates**: Suggests secure routing configurations

## 🔄 Integration Examples

### CI/CD Pipeline Integration
```yaml
# GitHub Actions example
- name: Azure Security Scan
  run: |
    python azure_secure_analyzer.py scan --output json --output-dir ./security-reports
    python azure_secure_analyzer.py scan --teams-webhook ${{ secrets.TEAMS_WEBHOOK }}
```

### Terraform Integration
```hcl
# Generate Terraform fixes
resource "local_file" "security_fixes" {
  content = data.external.security_scan.result.terraform_fixes
  filename = "${path.module}/security_fixes.tf"
}
```

## 📈 Advanced Features

### Custom Detection Rules
The tool can be extended with custom detection rules by modifying the detector classes:

```python
# Example: Custom NSG detector
class CustomNSGDetector(NSGDetector):
    def _analyze_nsg(self, nsg):
        # Add custom logic here
        issues = super()._analyze_nsg(nsg)
        # Add custom issues
        return issues
```

### API Integration
The tool can be used as a library:

```python
from azure_analyzer.core.scanner import AzureSecurityScanner

scanner = AzureSecurityScanner(subscription_id="your-sub-id")
results = scanner.scan_all()
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

- **Issues**: Report bugs and feature requests via GitHub Issues
- **Documentation**: Check the `/docs` folder for detailed documentation
- **Examples**: See `/examples` for usage examples and configurations

## 🔗 Related Tools

- **Azure Security Center**: For broader security monitoring
- **Azure Policy**: For governance and compliance
- **Azure Bastion**: For secure VM access
- **Azure Firewall**: For network security

---

**Note**: This tool is designed to complement existing Azure security tools and should be used as part of a comprehensive security strategy.
