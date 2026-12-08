"""
Pytest configuration and fixtures for benchmark validation tests.
"""

import pytest
import asyncio
import json
import tempfile
import os
from pathlib import Path
from datetime import datetime
from typing import Dict, Any

# Add parent directory to path for imports
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent.parent))


# ============================================================================
# UTILITIES FOR BENCHMARK TESTING
# ============================================================================

class MetricsCalculator:
    """Calculate validation metrics from scanner results."""
    
    def calculate_confusion_matrix(self, findings: list, ground_truth: dict) -> Dict[str, int]:
        """
        Calculate TP, FP, TN, FN from findings vs ground truth.
        
        Args:
            findings: List of vulnerability findings from scanner
            ground_truth: Ground truth database for the application
            
        Returns:
            Dict with tp, fp, tn, fn counts
        """
        tp = 0  # True Positive: Found in both scanner and ground truth
        fp = 0  # False Positive: Found by scanner but not in ground truth
        fn = 0  # False Negative: In ground truth but not found by scanner
        tn = 0  # True Negative: Not in either (calculated as safe inputs not in ground truth)
        
        # Create ground truth lookup
        gt_vulns = {}
        for vuln in ground_truth.get('vulnerabilities', []):
            key = self._create_vulnerability_key(vuln)
            gt_vulns[key] = vuln
        
        # Create findings lookup
        finding_keys = set()
        for finding in findings:
            key = self._create_vulnerability_key(finding)
            finding_keys.add(key)
        
        # Calculate TP: vulnerabilities found in both
        for key in finding_keys:
            if key in gt_vulns:
                tp += 1
        
        # Calculate FP: findings not in ground truth
        fp = len(finding_keys) - tp
        
        # Calculate FN: ground truth vulnerabilities not found
        fn = len(gt_vulns) - tp
        
        # TN is harder to calculate without knowing total safe inputs
        # For now, we'll focus on TP, FP, FN
        
        return {
            'tp': tp,
            'fp': fp,
            'fn': fn,
            'tn': 0  # Will be calculated differently if needed
        }
    
    def _create_vulnerability_key(self, vuln: dict) -> str:
        """Create a unique key for a vulnerability."""
        url = vuln.get('url', '')
        parameter = vuln.get('parameter', '')
        vuln_type = vuln.get('type', '')
        return f"{url}|{parameter}|{vuln_type}"
    
    def calculate_metrics(self, confusion_matrix: Dict[str, int]) -> Dict[str, float]:
        """
        Calculate precision, recall, F1, accuracy from confusion matrix.
        
        Args:
            confusion_matrix: Dict with tp, fp, tn, fn counts
            
        Returns:
            Dict with precision, recall, f1, accuracy
        """
        tp = confusion_matrix['tp']
        fp = confusion_matrix['fp']
        fn = confusion_matrix['fn']
        tn = confusion_matrix['tn']
        
        total_actual_positive = tp + fn
        total_actual_negative = fp + tn
        total_predicted_positive = tp + fp
        total = tp + fp + fn + tn
        
        if total == 0:
            return {
                'precision': 0.0,
                'recall': 0.0,
                'f1': 0.0,
                'accuracy': 0.0
            }
        
        precision = tp / total_predicted_positive if total_predicted_positive > 0 else 0.0
        recall = tp / total_actual_positive if total_actual_positive > 0 else 0.0
        accuracy = (tp + tn) / total if total > 0 else 0.0
        
        if precision + recall > 0:
            f1 = 2 * (precision * recall) / (precision + recall)
        else:
            f1 = 0.0
        
        return {
            'precision': precision,
            'recall': recall,
            'f1': f1,
            'accuracy': accuracy
        }
    
    def calculate_per_vulnerability_metrics(self, findings: list, ground_truth: dict) -> Dict[str, Dict[str, float]]:
        """
        Calculate metrics grouped by vulnerability type.
        
        Args:
            findings: List of vulnerability findings from scanner
            ground_truth: Ground truth database for the application
            
        Returns:
            Dict with metrics per vulnerability type
        """
        # Group by vulnerability type
        gt_by_type = {}
        for vuln in ground_truth.get('vulnerabilities', []):
            vuln_type = vuln.get('type', 'unknown')
            if vuln_type not in gt_by_type:
                gt_by_type[vuln_type] = []
            gt_by_type[vuln_type].append(vuln)
        
        findings_by_type = {}
        for finding in findings:
            vuln_type = finding.get('type', 'unknown')
            if vuln_type not in findings_by_type:
                findings_by_type[vuln_type] = []
            findings_by_type[vuln_type].append(finding)
        
        # Calculate metrics per type
        metrics_by_type = {}
        for vuln_type in set(list(gt_by_type.keys()) + list(findings_by_type.keys())):
            gt_vulns = gt_by_type.get(vuln_type, [])
            found_vulns = findings_by_type.get(vuln_type, [])
            
            confusion_matrix = self.calculate_confusion_matrix(found_vulns, {'vulnerabilities': gt_vulns})
            metrics = self.calculate_metrics(confusion_matrix)
            metrics_by_type[vuln_type] = metrics
        
        return metrics_by_type
    
    def calculate_confidence_intervals(self, metrics: Dict[str, float], sample_size: int, confidence: float = 0.95) -> Dict[str, tuple]:
        """
        Calculate confidence intervals using binomial proportion.
        
        Args:
            metrics: Dict with precision, recall values
            sample_size: Total number of samples
            confidence: Confidence level (default 0.95 for 95% CI)
            
        Returns:
            Dict with (lower_bound, upper_bound) tuples for each metric
        """
        from scipy import stats
        
        intervals = {}
        
        for metric_name, value in metrics.items():
            if metric_name in ['precision', 'recall', 'f1', 'accuracy']:
                if 0 < value < 1:
                    # Use binomial proportion confidence interval
                    # Using Wilson score interval for better accuracy
                    z = stats.norm.ppf((1 + confidence) / 2)
                    n = sample_size
                    p = value
                    
                    denominator = 1 + (z ** 2) / n
                    center = (p + (z ** 2) / (2 * n)) / denominator
                    margin = z * ((p * (1 - p) / n + (z ** 2) / (4 * n ** 2)) ** 0.5) / denominator
                    
                    lower = max(0, center - margin)
                    upper = min(1, center + margin)
                    intervals[metric_name] = (lower, upper)
                else:
                    intervals[metric_name] = (value, value)
        
        return intervals


class StatisticalAnalyzer:
    """Statistical analysis for validation results."""
    
    def hypothesis_test_precision(self, tp: int, fp: int, null_hypothesis: float = 0.8, alpha: float = 0.05) -> Dict[str, Any]:
        """
        Test if precision is significantly better than null hypothesis.
        
        Args:
            tp: True positive count
            fp: False positive count
            null_hypothesis: Baseline precision to test against
            alpha: Significance level (default 0.05)
            
        Returns:
            Dict with test results
        """
        from scipy import stats
        
        n = tp + fp
        if n == 0:
            return {'p_value': 1.0, 'significant': False, 'message': 'No samples'}
        
        observed_precision = tp / n
        
        # One-sided binomial test
        # H0: precision <= null_hypothesis
        # H1: precision > null_hypothesis
        # Use binomtest for scipy >= 1.7.0, binom_test for older versions
        if hasattr(stats, 'binomtest'):
            p_value = stats.binomtest(tp, n, p=null_hypothesis, alternative='greater').pvalue
        else:
            p_value = stats.binom_test(tp, n, p=null_hypothesis, alternative='greater')
        
        return {
            'p_value': p_value,
            'significant': p_value < alpha,
            'message': f"Precision {observed_precision:.2f} is {'significantly' if p_value < alpha else 'not significantly'} better than {null_hypothesis:.2f}"
        }
    
    def hypothesis_test_recall(self, tp: int, fn: int, null_hypothesis: float = 0.8, alpha: float = 0.05) -> Dict[str, Any]:
        """
        Test if recall is significantly better than null hypothesis.
        
        Args:
            tp: True positive count
            fn: False negative count
            null_hypothesis: Baseline recall to test against
            alpha: Significance level (default 0.05)
            
        Returns:
            Dict with test results
        """
        from scipy import stats
        
        n = tp + fn
        if n == 0:
            return {'p_value': 1.0, 'significant': False, 'message': 'No samples'}
        
        observed_recall = tp / n
        
        # One-sided binomial test
        # Use binomtest for scipy >= 1.7.0, binom_test for older versions
        if hasattr(stats, 'binomtest'):
            p_value = stats.binomtest(tp, n, p=null_hypothesis, alternative='greater').pvalue
        else:
            p_value = stats.binom_test(tp, n, p=null_hypothesis, alternative='greater')
        
        return {
            'p_value': p_value,
            'significant': p_value < alpha,
            'message': f"Recall {observed_recall:.2f} is {'significantly' if p_value < alpha else 'not significantly'} better than {null_hypothesis:.2f}"
        }
    
    def power_analysis(self, effect_size: float, sample_size: int, alpha: float = 0.05) -> Dict[str, float]:
        """
        Calculate statistical power of the test.
        
        Args:
            effect_size: Expected effect size (difference from null hypothesis)
            sample_size: Number of samples
            alpha: Significance level (default 0.05)
            
        Returns:
            Dict with power analysis results
        """
        from scipy import stats
        
        # Simplified power calculation for binomial test
        # This is an approximation
        n = sample_size
        p0 = 0.8  # null hypothesis precision
        p1 = min(1.0, p0 + effect_size)
        
        # Calculate power using normal approximation
        z_alpha = stats.norm.ppf(1 - alpha)
        z_beta = (p1 - p0) / ((p0 * (1 - p0) / n) ** 0.5)
        
        power = stats.norm.cdf(z_alpha + z_beta)
        
        return {
            'power': power,
            'sample_size_required': sample_size,
            'effect_size': effect_size,
            'alpha': alpha,
            'message': f"Statistical power: {power:.2f} with sample size {sample_size}"
        }


# ============================================================================
# FIXTURES
# ============================================================================

@pytest.fixture
def metrics_calculator():
    """Calculator for TP, FP, TN, FN metrics."""
    return MetricsCalculator()


@pytest.fixture
def statistical_analyzer():
    """Statistical analysis tools."""
    return StatisticalAnalyzer()


@pytest.fixture
def temp_benchmark_config():
    """Create a temporary benchmark configuration file for testing."""
    config = {
        "target_url": "http://test.local",
        "maturity_level": 1,
        "max_concurrent_requests": 10,
        "request_timeout": 30,
        "enable_control_payloads": True,
        "control_payload_threshold": 0.1,
        "enable_advanced_oob": False,
        "authentication_test_suite_enabled": False,
        "dual_session_idor_enabled": False,
        "multi_vector_confirmation": True,
        "internal_consensus_enabled": True,
        "heuristic_regression_oracle": {
            "enabled": True,
            "benign_sample_size": 50,
            "regression_retries": 3,
            "regression_delay": 1.0
        },
        "proof_of_exploitation": {
            "enabled": True
        },
        "request_cache": {
            "enabled": True,
            "max_size": 100,
            "default_ttl": 300
        },
        "vulnerability_storage": {
            "db_path": ":memory:",
            "cleanup_old_vulnerabilities": False
        }
    }
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump(config, f)
        temp_path = f.name
    
    yield temp_path
    
    # Cleanup
    try:
        os.unlink(temp_path)
    except:
        pass


@pytest.fixture
def sample_ground_truth():
    """Sample ground truth for testing."""
    return {
        "application": "Test Application",
        "version": "v1.0.0",
        "vulnerabilities": [
            {
                "id": "TEST-001",
                "type": "SQL Injection",
                "subtype": "error-based",
                "url": "http://test.local/api/users",
                "parameter": "id",
                "payload": "' OR 1=1--",
                "severity": "high",
                "cwe": "CWE-89",
                "exploitable": True,
                "evidence": "MySQL syntax error"
            },
            {
                "id": "TEST-002",
                "type": "XSS",
                "subtype": "reflected",
                "url": "http://test.local/search",
                "parameter": "q",
                "payload": "<script>alert(1)</script>",
                "severity": "medium",
                "cwe": "CWE-79",
                "exploitable": True,
                "evidence": "Payload reflected"
            },
            {
                "id": "TEST-003",
                "type": "Path Traversal",
                "subtype": "unix",
                "url": "http://test.local/file",
                "parameter": "path",
                "payload": "../../../etc/passwd",
                "severity": "high",
                "cwe": "CWE-22",
                "exploitable": True,
                "evidence": "root:x:0:0:root:/root:/bin/bash"
            }
        ]
    }


@pytest.fixture
def sample_findings():
    """Sample scanner findings for testing."""
    return [
        {
            "id": "SCAN-001",
            "type": "SQL Injection",
            "url": "http://test.local/api/users",
            "parameter": "id",
            "payload": "' OR 1=1--",
            "severity": "high",
            "cwe": "CWE-89",
            "confidence": 0.85
        },
        {
            "id": "SCAN-002",
            "type": "XSS",
            "url": "http://test.local/search",
            "parameter": "q",
            "payload": "<script>alert(1)</script>",
            "severity": "medium",
            "cwe": "CWE-79",
            "confidence": 0.90
        },
        {
            "id": "SCAN-003",
            "type": "Path Traversal",
            "url": "http://test.local/file",
            "parameter": "path",
            "payload": "../../../etc/passwd",
            "severity": "high",
            "cwe": "CWE-22",
            "confidence": 0.75
        },
        {
            "id": "SCAN-004",
            "type": "SQL Injection",
            "url": "http://test.local/api/posts",
            "parameter": "id",
            "payload": "' OR 1=1--",
            "severity": "high",
            "cwe": "CWE-89",
            "confidence": 0.60
        }
    ]
