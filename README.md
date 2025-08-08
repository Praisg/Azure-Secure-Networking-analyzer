# Azure Secure Networking Analyzer 🔒

A lightweight tool to detect and fix misconfigured Azure network components (NSGs, firewalls, public endpoints, route tables).

## 🎯 Quick Start Guide

### Step 1: Prerequisites
- **Python 3.8+** installed
- **Azure CLI** installed and authenticated
- **Azure subscription** (any type - including student subscriptions)

### Step 2: Installation

```bash
# 1. Clone the repository
git clone <your-repo-url>
cd Azure-Secure-Networking-analyzer

# 2. Install Python dependencies
pip install -r requirements_azure_analyzer.txt

# 3. Authenticate with Azure (if not already done)
az login
```

### Step 3: Basic Usage

#### For Full Azure Subscriptions:
```bash
# Scan your entire Azure subscription
python3 azure_secure_analyzer.py scan

# Scan specific resource group
python3 azure_secure_analyzer.py scan --resource-group my-resource-group

# Generate reports in all formats
python3 azure_secure_analyzer.py scan --output all
```

#### For Student Subscriptions (Limited Access):
```bash
# Check what resources you can access
python3 azure_secure_analyzer_student.py check-permissions

# Run demo scan with sample data
python3 azure_secure_analyzer_student.py demo --output all

# Create test resources (optional)
python3 azure_secure_analyzer_student.py create-test-resources
```

### Step 4: View Results

Reports are generated in the `./reports` directory:
- **JSON**: Machine-readable format
- **Markdown**: Human-readable documentation  
- **HTML**: Web-friendly with styling

## 🚨 What It Detects

### Security Issues Found:
- **Critical ports (22/3389) open to internet**
- **Unprotected resources with public IPs**
- **Overly permissive NSG rules**
- **Route table and firewall conflicts**
- **VMs without proper network protection**
- **Unused public IP addresses**

### Example Output:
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

🚨 Total issues found: 5
Check the generated reports for detailed information and fix suggestions.
============================================================
```

## 🔧 Advanced Usage

### Generate Fix Suggestions
```bash
# Generate fix suggestions with AI
python3 azure_secure_analyzer.py scan --suggest-fixes

# Generate Terraform fixes
python3 azure_secure_analyzer.py fix --generate-terraform
```

### Send Alerts
```bash
# Send alerts to Microsoft Teams
python3 azure_secure_analyzer.py scan --teams-webhook "https://your-webhook-url"

# Send email alerts
python3 azure_secure_analyzer.py scan --email "admin@company.com"
```

### Configuration
```bash
# Initialize configuration
python3 azure_secure_analyzer.py config --init

# Show current configuration
python3 azure_secure_analyzer.py config --show
```

## 📊 Report Formats

### JSON Report (Machine-readable)
```json
{
  "scan_timestamp": "2024-01-15T14:30:25",
  "summary": {
    "total_issues": 5,
    "critical_issues": 1,
    "high_issues": 2,
    "medium_issues": 2
  },
  "issues": {
    "nsg": [...],
    "public_ips": [...],
    "firewalls": [...]
  }
}
```

### Markdown Report (Human-readable)
```markdown
# Azure Security Scan Report
**Generated:** 2024-01-15 14:30:25

## Summary
- **Total Issues:** 5
- **Critical Issues:** 1
- **High Issues:** 2
- **Medium Issues:** 2

## NSG
**Issues Found:** 3

### 🚨 NSG production-nsg allows internet access to critical port(s)
**Severity:** CRITICAL
**Resource:** production-nsg
**Description:** Rule 'allow-ssh' allows inbound traffic from internet to port 22
**Fix Suggestion:** Restrict access to port 22 from specific IP ranges only
```

## 🛡️ Security Features

### Detection Capabilities
- **Critical Port Exposure**: SSH (22), RDP (3389), Database ports
- **Public IP Analysis**: Unnecessary public exposure
- **Firewall Policy Review**: Azure Firewall configurations
- **Route Table Security**: UDR security bypasses
- **VM Security**: VMs without network protection

### Fix Suggestions
- **NSG Rule Optimization**: Specific rule modifications
- **Public IP Removal**: Unused public IPs
- **Firewall Policy Creation**: Policy setup guidance
- **Route Table Updates**: Secure routing configurations

## 🔄 Integration Examples

### GitHub Actions
```yaml
- name: Azure Security Scan
  run: |
    python3 azure_secure_analyzer.py scan --output json
    python3 azure_secure_analyzer.py scan --teams-webhook ${{ secrets.TEAMS_WEBHOOK }}
```

### Terraform Integration
```hcl
# Generate Terraform fixes
resource "local_file" "security_fixes" {
  content = data.external.security_scan.result.terraform_fixes
  filename = "${path.module}/security_fixes.tf"
}
```

## 🎓 Student Edition

If you're using an Azure for Students Starter subscription:

1. **Limited Access**: Student subscriptions have restricted access to certain Azure services
2. **Demo Mode**: Use `azure_secure_analyzer_student.py` for demo functionality
3. **Test Resources**: Create test resources to learn about Azure security
4. **Real Learning**: Understand security concepts even with limited resources

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License.

## 🆘 Support

- **Issues**: Report bugs via GitHub Issues
- **Documentation**: Check `/docs` for detailed documentation
- **Examples**: See `/examples` for usage examples

## 🔗 Related Tools

- **Azure Security Center**: Broader security monitoring
- **Azure Policy**: Governance and compliance
- **Azure Bastion**: Secure VM access
- **Azure Firewall**: Network security

---

**Note**: This tool complements existing Azure security tools and should be part of a comprehensive security strategy.
