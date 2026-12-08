"""
Reproducibility tests for scanner consistency.

These tests ensure the scanner produces consistent results across multiple runs.
"""

import pytest


class TestReproducibility:
    """Test scanner reproducibility across multiple runs."""
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_metrics_calculator_deterministic(self, sample_ground_truth, sample_findings, metrics_calculator):
        """Test that metrics calculation is deterministic."""
        # Calculate metrics twice
        metrics1 = metrics_calculator.calculate_metrics(
            metrics_calculator.calculate_confusion_matrix(sample_findings, sample_ground_truth)
        )
        metrics2 = metrics_calculator.calculate_metrics(
            metrics_calculator.calculate_confusion_matrix(sample_findings, sample_ground_truth)
        )
        
        # Should be identical
        assert metrics1['precision'] == metrics2['precision']
        assert metrics1['recall'] == metrics2['recall']
        assert metrics1['f1'] == metrics2['f1']
        assert metrics1['accuracy'] == metrics2['accuracy']
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_vulnerability_key_deterministic(self, metrics_calculator):
        """Test that vulnerability key generation is deterministic."""
        vuln = {
            'url': 'http://test.local/api/users',
            'parameter': 'id',
            'type': 'SQL Injection'
        }
        
        key1 = metrics_calculator._create_vulnerability_key(vuln)
        key2 = metrics_calculator._create_vulnerability_key(vuln)
        key3 = metrics_calculator._create_vulnerability_key(vuln)
        
        # All keys should be identical
        assert key1 == key2 == key3
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_ground_truth_loading_deterministic(self):
        """Test that ground truth loading is deterministic."""
        from tests.benchmark.targets.juice_shop_target import JuiceShopTarget
        
        target1 = JuiceShopTarget()
        target2 = JuiceShopTarget()
        
        gt1 = target1.get_ground_truth()
        gt2 = target2.get_ground_truth()
        
        # Should be identical
        assert gt1['application'] == gt2['application']
        assert len(gt1['vulnerabilities']) == len(gt2['vulnerabilities'])
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_confidence_interval_deterministic(self, metrics_calculator):
        """Test that confidence interval calculation is deterministic."""
        metrics = {
            'precision': 0.84,
            'recall': 0.89,
            'f1': 0.86,
            'accuracy': 0.99
        }
        
        intervals1 = metrics_calculator.calculate_confidence_intervals(metrics, sample_size=50)
        intervals2 = metrics_calculator.calculate_confidence_intervals(metrics, sample_size=50)
        
        # Should be identical
        for metric_name in intervals1:
            assert intervals1[metric_name] == intervals2[metric_name]
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_statistical_analysis_deterministic(self, statistical_analyzer):
        """Test that statistical analysis is deterministic."""
        result1 = statistical_analyzer.hypothesis_test_precision(tp=42, fp=8, null_hypothesis=0.8)
        result2 = statistical_analyzer.hypothesis_test_precision(tp=42, fp=8, null_hypothesis=0.8)
        
        # Should be identical
        assert result1['p_value'] == result2['p_value']
        assert result1['significant'] == result2['significant']
