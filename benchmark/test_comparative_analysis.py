"""
Comparative analysis framework for scanner vs other tools.

These tests provide a framework for comparing scanner results against other security tools.
"""

import pytest


class TestComparativeAnalysis:
    """Comparative analysis framework for scanner vs other tools."""
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    @pytest.mark.optional
    def test_comparative_metrics_calculator(self):
        """Test comparative metrics calculation framework."""
        # This is a placeholder for comparative analysis
        # Actual implementation would require running other tools
        
        # Example results from different tools
        tool_results = {
            'this_scanner': {
                'tp': 42,
                'fp': 8,
                'fn': 5,
                'tn': 1200
            },
            'tool_a': {
                'tp': 38,
                'fp': 12,
                'fn': 9,
                'tn': 1200
            },
            'tool_b': {
                'tp': 45,
                'fp': 15,
                'fn': 2,
                'tn': 1200
            }
        }
        
        # Calculate metrics for each tool
        results = {}
        for tool_name, confusion_matrix in tool_results.items():
            tp = confusion_matrix['tp']
            fp = confusion_matrix['fp']
            fn = confusion_matrix['fn']
            tn = confusion_matrix['tn']
            
            precision = tp / (tp + fp) if (tp + fp) > 0 else 0
            recall = tp / (tp + fn) if (tp + fn) > 0 else 0
            f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
            
            results[tool_name] = {
                'precision': precision,
                'recall': recall,
                'f1': f1
            }
        
        # Verify calculations
        assert 'this_scanner' in results
        assert 'tool_a' in results
        assert 'tool_b' in results
        
        # All metrics should be in valid range
        for tool_name, metrics in results.items():
            assert 0 <= metrics['precision'] <= 1
            assert 0 <= metrics['recall'] <= 1
            assert 0 <= metrics['f1'] <= 1
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_relative_performance_calculation(self):
        """Test relative performance calculation."""
        # Example metrics
        baseline = {'precision': 0.80, 'recall': 0.80, 'f1': 0.80}
        scanner = {'precision': 0.84, 'recall': 0.89, 'f1': 0.86}
        
        # Calculate relative improvement
        precision_improvement = (scanner['precision'] - baseline['precision']) / baseline['precision']
        recall_improvement = (scanner['recall'] - baseline['recall']) / baseline['recall']
        f1_improvement = (scanner['f1'] - baseline['f1']) / baseline['f1']
        
        # All should be positive (scanner is better)
        assert precision_improvement > 0
        assert recall_improvement > 0
        assert f1_improvement > 0
        
        # Precision: (0.84 - 0.80) / 0.80 = 0.05 (5% improvement)
        assert abs(precision_improvement - 0.05) < 0.01
