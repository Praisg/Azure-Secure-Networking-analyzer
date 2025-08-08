#!/usr/bin/env python3
"""
Setup script for Azure Secure Networking Analyzer
"""

import os
import sys
import subprocess
from pathlib import Path


def check_python_version():
    """Check if Python version is compatible"""
    if sys.version_info < (3, 8):
        print("❌ Python 3.8 or higher is required")
        print(f"Current version: {sys.version}")
        return False
    print(f"✅ Python version: {sys.version}")
    return True


def install_dependencies():
    """Install required dependencies"""
    print("📦 Installing dependencies...")
    
    try:
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", "-r", "requirements_azure_analyzer.txt"
        ])
        print("✅ Dependencies installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to install dependencies: {e}")
        return False


def create_directories():
    """Create necessary directories"""
    print("📁 Creating directories...")
    
    directories = [
        "reports",
        "logs",
        "examples",
        "tests"
    ]
    
    for directory in directories:
        Path(directory).mkdir(exist_ok=True)
        print(f"✅ Created directory: {directory}")


def check_azure_cli():
    """Check if Azure CLI is installed"""
    print("🔍 Checking Azure CLI...")
    
    try:
        result = subprocess.run(["az", "--version"], capture_output=True, text=True)
        if result.returncode == 0:
            print("✅ Azure CLI is installed")
            return True
        else:
            print("⚠️  Azure CLI not found or not working properly")
            return False
    except FileNotFoundError:
        print("❌ Azure CLI not found")
        print("Please install Azure CLI: https://docs.microsoft.com/en-us/cli/azure/install-azure-cli")
        return False


def check_azure_auth():
    """Check if user is authenticated to Azure"""
    print("🔐 Checking Azure authentication...")
    
    try:
        result = subprocess.run(["az", "account", "show"], capture_output=True, text=True)
        if result.returncode == 0:
            print("✅ Authenticated to Azure")
            return True
        else:
            print("⚠️  Not authenticated to Azure")
            print("Run 'az login' to authenticate")
            return False
    except Exception as e:
        print(f"❌ Error checking Azure authentication: {e}")
        return False


def create_config_file():
    """Create default configuration file"""
    print("⚙️  Creating configuration file...")
    
    config_content = '''{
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
}'''
    
    try:
        with open("azure_analyzer_config.json", "w") as f:
            f.write(config_content)
        print("✅ Configuration file created: azure_analyzer_config.json")
        return True
    except Exception as e:
        print(f"❌ Failed to create configuration file: {e}")
        return False


def run_tests():
    """Run basic tests"""
    print("🧪 Running tests...")
    
    try:
        result = subprocess.run([
            sys.executable, "-m", "pytest", "tests/test_azure_analyzer.py", "-v"
        ])
        if result.returncode == 0:
            print("✅ Tests passed")
            return True
        else:
            print("⚠️  Some tests failed")
            return False
    except Exception as e:
        print(f"❌ Failed to run tests: {e}")
        return False


def main():
    """Main setup function"""
    print("🚀 Azure Secure Networking Analyzer Setup")
    print("=" * 50)
    
    # Check Python version
    if not check_python_version():
        sys.exit(1)
    
    # Install dependencies
    if not install_dependencies():
        sys.exit(1)
    
    # Create directories
    create_directories()
    
    # Check Azure CLI
    azure_cli_ok = check_azure_cli()
    
    # Check Azure authentication
    azure_auth_ok = check_azure_auth()
    
    # Create configuration file
    create_config_file()
    
    # Run tests
    run_tests()
    
    print("\n" + "=" * 50)
    print("🎉 Setup completed!")
    print("\nNext steps:")
    print("1. Configure your settings in azure_analyzer_config.json")
    print("2. Run: python azure_secure_analyzer.py config --init")
    print("3. Test with: python azure_secure_analyzer.py scan")
    
    if not azure_cli_ok:
        print("\n⚠️  Please install Azure CLI: https://docs.microsoft.com/en-us/cli/azure/install-azure-cli")
    
    if not azure_auth_ok:
        print("\n⚠️  Please run 'az login' to authenticate with Azure")
    
    print("\nFor more information, see README_Azure_Analyzer.md")


if __name__ == "__main__":
    main()
