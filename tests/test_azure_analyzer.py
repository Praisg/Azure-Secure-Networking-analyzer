"""
Tests for Azure Secure Networking Analyzer
"""

import pytest
from unittest.mock import Mock, patch
from azure_analyzer.core.scanner import AzureSecurityScanner
from azure_analyzer.core.reporter import SecurityReporter
from azure_analyzer.core.fixer import SecurityFixer
from azure_analyzer.detectors.nsg_detector import NSGDetector


class TestNSGDetector:
    """Test NSG detector functionality"""
    
    def test_critical_port_detection(self):
        """Test detection of critical ports"""
        detector = NSGDetector(Mock())
        
        # Test critical port detection
        assert detector._has_critical_ports(Mock(destination_port_range='22'))
        assert detector._has_critical_ports(Mock(destination_port_range='3389'))
        assert not detector._has_critical_ports(Mock(destination_port_range='80'))
    
    def test_internet_source_detection(self):
        """Test detection of internet sources"""
        detector = NSGDetector(Mock())
        
        # Test internet source detection
        assert detector._is_internet_source('0.0.0.0/0')
        assert detector._is_internet_source('*')
        assert not detector._is_internet_source('192.168.1.0/24')
    
    def test_overly_broad_ports(self):
        """Test detection of overly broad port ranges"""
        detector = NSGDetector(Mock())
        
        # Test overly broad port detection
        assert detector._is_overly_broad_ports(Mock(destination_port_range='*'))
        assert detector._is_overly_broad_ports(Mock(destination_port_range='1-200'))
        assert not detector._is_overly_broad_ports(Mock(destination_port_range='80-90'))


class TestSecurityReporter:
    """Test security reporter functionality"""
    
    def test_summary_generation(self):
        """Test summary generation"""
        reporter = SecurityReporter()
        
        # Mock scan results
        scan_results = {
            'nsg': [
                {'severity': 'critical', 'title': 'Test Issue'},
                {'severity': 'high', 'title': 'Test Issue 2'}
            ],
            'public_ips': [
                {'severity': 'medium', 'title': 'Test Issue 3'}
            ]
        }
        
        summary = reporter._generate_summary(scan_results)
        
        assert summary['total_issues'] == 3
        assert summary['critical_issues'] == 1
        assert summary['high_issues'] == 1
        assert summary['medium_issues'] == 1
        assert summary['low_issues'] == 0
    
    def test_severity_emoji(self):
        """Test severity emoji mapping"""
        reporter = SecurityReporter()
        
        assert reporter._get_severity_emoji('critical') == '🚨'
        assert reporter._get_severity_emoji('high') == '⚠️'
        assert reporter._get_severity_emoji('medium') == '⚡'
        assert reporter._get_severity_emoji('low') == 'ℹ️'


class TestSecurityFixer:
    """Test security fixer functionality"""
    
    def test_fix_suggestion_generation(self):
        """Test fix suggestion generation"""
        fixer = SecurityFixer()
        
        # Mock issue
        issue = {
            'title': 'NSG production-nsg allows internet access to critical port(s)',
            'resource_name': 'production-nsg',
            'severity': 'critical',
            'description': 'Test description',
            'fix_suggestion': 'Test fix suggestion'
        }
        
        suggestion = fixer._generate_fix_suggestion(issue, 'nsg')
        
        assert suggestion is not None
        assert suggestion['resource_name'] == 'production-nsg'
        assert suggestion['severity'] == 'critical'
        assert 'manual_steps' in suggestion


if __name__ == "__main__":
    pytest.main([__file__])
