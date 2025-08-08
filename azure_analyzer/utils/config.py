"""
Configuration management for Azure Secure Networking Analyzer
"""

import json
import os
from pathlib import Path
from typing import Dict, Any


class Config:
    """Configuration management class"""
    
    def __init__(self, config_file: str = 'azure_analyzer_config.json'):
        self.config_file = config_file
        self.config = self._load_config()
    
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from file or create default"""
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    return json.load(f)
            except Exception:
                return self._get_default_config()
        else:
            return self._get_default_config()
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Get default configuration"""
        return {
            'azure': {
                'subscription_id': None,
                'resource_group': None,
                'use_managed_identity': True
            },
            'scanning': {
                'critical_ports': [22, 23, 3389, 1433, 3306, 5432, 6379, 27017, 9200, 5601],
                'max_issues_per_resource': 50,
                'include_low_severity': True
            },
            'reporting': {
                'default_output_format': 'markdown',
                'default_output_dir': './reports',
                'include_fix_suggestions': True
            },
            'alerts': {
                'teams_webhook_url': None,
                'email_recipients': [],
                'alert_on_critical_only': False
            },
            'fixes': {
                'auto_apply': False,
                'require_confirmation': True,
                'backup_before_fix': True
            }
        }
    
    def save_config(self):
        """Save configuration to file"""
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=2)
        except Exception as e:
            print(f"Error saving configuration: {e}")
    
    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value"""
        keys = key.split('.')
        value = self.config
        
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        
        return value
    
    def set(self, key: str, value: Any):
        """Set configuration value"""
        keys = key.split('.')
        config = self.config
        
        # Navigate to the parent of the target key
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        
        # Set the value
        config[keys[-1]] = value
        self.save_config()
    
    def initialize(self):
        """Initialize configuration with user input"""
        print("Azure Secure Networking Analyzer Configuration")
        print("=" * 50)
        
        # Azure settings
        print("\nAzure Settings:")
        subscription_id = input("Azure Subscription ID (optional): ").strip()
        if subscription_id:
            self.set('azure.subscription_id', subscription_id)
        
        resource_group = input("Default Resource Group (optional): ").strip()
        if resource_group:
            self.set('azure.resource_group', resource_group)
        
        # Scanning settings
        print("\nScanning Settings:")
        include_low = input("Include low severity issues? (y/n, default: y): ").strip().lower()
        if include_low in ['n', 'no']:
            self.set('scanning.include_low_severity', False)
        
        # Reporting settings
        print("\nReporting Settings:")
        output_format = input("Default output format (json/markdown/html, default: markdown): ").strip()
        if output_format in ['json', 'markdown', 'html']:
            self.set('reporting.default_output_format', output_format)
        
        output_dir = input("Default output directory (default: ./reports): ").strip()
        if output_dir:
            self.set('reporting.default_output_dir', output_dir)
        
        # Alert settings
        print("\nAlert Settings:")
        teams_webhook = input("Microsoft Teams webhook URL (optional): ").strip()
        if teams_webhook:
            self.set('alerts.teams_webhook_url', teams_webhook)
        
        email = input("Email recipients (comma-separated, optional): ").strip()
        if email:
            self.set('alerts.email_recipients', [e.strip() for e in email.split(',')])
        
        # Fix settings
        print("\nFix Settings:")
        auto_apply = input("Auto-apply fixes? (y/n, default: n): ").strip().lower()
        if auto_apply in ['y', 'yes']:
            self.set('fixes.auto_apply', True)
        
        self.save_config()
        print(f"\nConfiguration saved to: {self.config_file}")
    
    def show(self):
        """Show current configuration"""
        print("Current Configuration:")
        print("=" * 30)
        print(json.dumps(self.config, indent=2))
    
    def validate(self) -> bool:
        """Validate configuration"""
        errors = []
        
        # Check Azure settings
        if not self.get('azure.use_managed_identity') and not self.get('azure.subscription_id'):
            errors.append("Either subscription_id or use_managed_identity must be configured")
        
        # Check output directory
        output_dir = self.get('reporting.default_output_dir')
        if output_dir and not os.path.exists(output_dir):
            try:
                Path(output_dir).mkdir(parents=True, exist_ok=True)
            except Exception:
                errors.append(f"Cannot create output directory: {output_dir}")
        
        if errors:
            print("Configuration errors found:")
            for error in errors:
                print(f"  - {error}")
            return False
        
        return True
