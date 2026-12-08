"""
Ground truth validation tests for the scanner.

These tests validate scanner accuracy against known vulnerabilities in benchmark applications.
"""

import pytest
import json
from pathlib import Path
from tests.benchmark.targets.juice_shop_target import JuiceShopTarget
from tests.benchmark.targets.dvwa_target import DVWATarget
from tests.benchmark.targets.webgoat_target import WebGoatTarget


class TestGroundTruthValidation:
    """Validate scanner against ground truth vulnerabilities."""
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_metrics_calculator_confusion_matrix(self, sample_ground_truth, sample_findings, metrics_calculator):
        """Test confusion matrix calculation."""
        confusion_matrix = metrics_calculator.calculate_confusion_matrix(sample_findings, sample_ground_truth)
        
        # Should find 3 TP (matches ground truth)
        assert confusion_matrix['tp'] == 3
        # Should have 1 FP (SCAN-004 not in ground truth)
        assert confusion_matrix['fp'] == 1
        # Should have 0 FN (all ground truth found)
        assert confusion_matrix['fn'] == 0
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_metrics_calculator_metrics(self, metrics_calculator):
        """Test metrics calculation from confusion matrix."""
        confusion_matrix = {
            'tp': 42,
            'fp': 8,
            'tn': 1200,
            'fn': 5
        }
        
        metrics = metrics_calculator.calculate_metrics(confusion_matrix)
        
        # Expected: precision = 42/(42+8) = 0.84
        assert abs(metrics['precision'] - 0.84) < 0.01
        # Expected: recall = 42/(42+5) = 0.89
        assert abs(metrics['recall'] - 0.89) < 0.01
        # Expected: accuracy = (42+1200)/(42+8+1200+5) = 0.99
        assert abs(metrics['accuracy'] - 0.99) < 0.01
        # F1 should be between precision and recall
        assert 0.84 <= metrics['f1'] <= 0.89
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_metrics_calculator_per_vulnerability_type(self, sample_ground_truth, sample_findings, metrics_calculator):
        """Test per-vulnerability type metrics calculation."""
        metrics_by_type = metrics_calculator.calculate_per_vulnerability_metrics(sample_findings, sample_ground_truth)
        
        # Should have metrics for SQL Injection, XSS, Path Traversal
        assert 'SQL Injection' in metrics_by_type
        assert 'XSS' in metrics_by_type
        assert 'Path Traversal' in metrics_by_type
        
        # Check that metrics are valid (0-1 range)
        for vuln_type, metrics in metrics_by_type.items():
            assert 0 <= metrics['precision'] <= 1
            assert 0 <= metrics['recall'] <= 1
            assert 0 <= metrics['f1'] <= 1
            assert 0 <= metrics['accuracy'] <= 1
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_metrics_calculator_confidence_intervals(self, metrics_calculator):
        """Test confidence interval calculation."""
        metrics = {
            'precision': 0.84,
            'recall': 0.89,
            'f1': 0.86,
            'accuracy': 0.99
        }
        
        intervals = metrics_calculator.calculate_confidence_intervals(metrics, sample_size=50)
        
        # Should have intervals for all metrics
        assert 'precision' in intervals
        assert 'recall' in intervals
        assert 'f1' in intervals
        assert 'accuracy' in intervals
        
        # Each interval should be a tuple of (lower, upper)
        for metric_name, interval in intervals.items():
            assert isinstance(interval, tuple)
            assert len(interval) == 2
            assert interval[0] <= interval[1]
            assert 0 <= interval[0] <= 1
            assert 0 <= interval[1] <= 1
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_juice_shop_ground_truth_loading(self):
        """Test that Juice Shop ground truth loads correctly."""
        target = JuiceShopTarget()
        ground_truth = target.get_ground_truth()
        
        assert ground_truth is not None
        assert ground_truth['application'] == 'OWASP Juice Shop'
        assert 'vulnerabilities' in ground_truth
        assert len(ground_truth['vulnerabilities']) > 0
        
        # Check first vulnerability structure
        first_vuln = ground_truth['vulnerabilities'][0]
        assert 'id' in first_vuln
        assert 'type' in first_vuln
        assert 'url' in first_vuln
        assert 'parameter' in first_vuln
        assert 'payload' in first_vuln
        assert 'severity' in first_vuln
        assert 'cwe' in first_vuln
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_dvwa_ground_truth_loading(self):
        """Test that DVWA ground truth loads correctly."""
        target = DVWATarget()
        ground_truth = target.get_ground_truth()
        
        assert ground_truth is not None
        assert ground_truth['application'] == 'Damn Vulnerable Web App (DVWA)'
        assert 'vulnerabilities' in ground_truth
        assert len(ground_truth['vulnerabilities']) > 0
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_webgoat_ground_truth_loading(self):
        """Test that WebGoat ground truth loads correctly."""
        target = WebGoatTarget()
        ground_truth = target.get_ground_truth()
        
        assert ground_truth is not None
        assert ground_truth['application'] == 'WebGoat'
        assert 'vulnerabilities' in ground_truth
        assert len(ground_truth['vulnerabilities']) > 0
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_juice_shop_vulnerability_retrieval(self):
        """Test retrieving specific vulnerability by ID."""
        target = JuiceShopTarget()
        vuln = target.get_vulnerability_by_id('JUICE-SHOP-001')
        
        assert vuln is not None
        assert vuln['id'] == 'JUICE-SHOP-001'
        assert vuln['type'] == 'SQL Injection'
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_juice_shop_vulnerability_urls(self):
        """Test getting vulnerability URLs."""
        target = JuiceShopTarget()
        urls = target.get_vulnerability_urls()
        
        assert len(urls) > 0
        assert all(url.startswith('http') for url in urls)
        # Should be unique
        assert len(urls) == len(set(urls))
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_vulnerability_key_generation(self, metrics_calculator):
        """Test vulnerability key generation for deduplication."""
        vuln1 = {
            'url': 'http://test.local/api/users',
            'parameter': 'id',
            'type': 'SQL Injection'
        }
        vuln2 = {
            'url': 'http://test.local/api/users',
            'parameter': 'id',
            'type': 'SQL Injection'
        }
        vuln3 = {
            'url': 'http://test.local/api/posts',
            'parameter': 'id',
            'type': 'SQL Injection'
        }
        
        key1 = metrics_calculator._create_vulnerability_key(vuln1)
        key2 = metrics_calculator._create_vulnerability_key(vuln2)
        key3 = metrics_calculator._create_vulnerability_key(vuln3)
        
        # Same vulnerabilities should have same key
        assert key1 == key2
        # Different vulnerabilities should have different keys
        assert key1 != key3
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_empty_findings_handling(self, sample_ground_truth, metrics_calculator):
        """Test handling of empty findings."""
        confusion_matrix = metrics_calculator.calculate_confusion_matrix([], sample_ground_truth)
        
        # Should have 0 TP, 0 FP, and FN = total ground truth
        assert confusion_matrix['tp'] == 0
        assert confusion_matrix['fp'] == 0
        assert confusion_matrix['fn'] == len(sample_ground_truth['vulnerabilities'])
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_empty_ground_truth_handling(self, sample_findings, metrics_calculator):
        """Test handling of empty ground truth."""
        empty_ground_truth = {'vulnerabilities': []}
        confusion_matrix = metrics_calculator.calculate_confusion_matrix(sample_findings, empty_ground_truth)
        
        # Should have 0 TP, FP = total findings, 0 FN
        assert confusion_matrix['tp'] == 0
        assert confusion_matrix['fp'] == len(sample_findings)
        assert confusion_matrix['fn'] == 0
