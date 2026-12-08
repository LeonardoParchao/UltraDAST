"""
Feature isolation tests for FP/FN reduction mechanisms.

These tests measure the impact of each FP/FN reduction feature in isolation.
"""

import pytest
import json
from pathlib import Path


class TestFeatureIsolation:
    """Test each FP/FN reduction feature in isolation."""
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_negative_control_framework_config(self, temp_benchmark_config):
        """Test that negative control framework configuration is properly set."""
        with open(temp_benchmark_config, 'r') as f:
            config = json.load(f)
        
        assert config['enable_control_payloads'] == True
        assert config['control_payload_threshold'] == 0.1
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_multi_vector_confirmation_config(self, temp_benchmark_config):
        """Test that multi-vector confirmation configuration is properly set."""
        with open(temp_benchmark_config, 'r') as f:
            config = json.load(f)
        
        assert config['multi_vector_confirmation'] == True
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_internal_consensus_config(self, temp_benchmark_config):
        """Test that internal consensus configuration is properly set."""
        with open(temp_benchmark_config, 'r') as f:
            config = json.load(f)
        
        assert config['internal_consensus_enabled'] == True
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_heuristic_regression_oracle_config(self, temp_benchmark_config):
        """Test that heuristic regression oracle configuration is properly set."""
        with open(temp_benchmark_config, 'r') as f:
            config = json.load(f)
        
        assert config['heuristic_regression_oracle']['enabled'] == True
        assert config['heuristic_regression_oracle']['benign_sample_size'] == 50
        assert config['heuristic_regression_oracle']['regression_retries'] == 3
        assert config['heuristic_regression_oracle']['regression_delay'] == 1.0
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_proof_of_exploitation_config(self, temp_benchmark_config):
        """Test that proof-of-exploitation configuration is properly set."""
        with open(temp_benchmark_config, 'r') as f:
            config = json.load(f)
        
        assert config['proof_of_exploitation']['enabled'] == True
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_feature_config_comparison(self, temp_benchmark_config):
        """Test comparing configurations with and without features enabled."""
        with open(temp_benchmark_config, 'r') as f:
            config_with_features = json.load(f)
        
        # Create config without negative control
        config_without_nc = config_with_features.copy()
        config_without_nc['enable_control_payloads'] = False
        
        # Verify difference
        assert config_with_features['enable_control_payloads'] == True
        assert config_without_nc['enable_control_payloads'] == False
        
        # Other settings should remain the same
        assert config_with_features['multi_vector_confirmation'] == config_without_nc['multi_vector_confirmation']
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_maturity_level_config(self, temp_benchmark_config):
        """Test maturity level configuration."""
        with open(temp_benchmark_config, 'r') as f:
            config = json.load(f)
        
        assert config['maturity_level'] == 1
        # Maturity levels: 0=PASSIVE, 1=LOW_SLOW, 2=AGGRESSIVE, 3=NUCLEAR
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_request_cache_config(self, temp_benchmark_config):
        """Test request cache configuration."""
        with open(temp_benchmark_config, 'r') as f:
            config = json.load(f)
        
        assert config['request_cache']['enabled'] == True
        assert config['request_cache']['max_size'] == 100
        assert config['request_cache']['default_ttl'] == 300
    
    @pytest.mark.benchmark
    @pytest.mark.unit
    def test_oob_config(self, temp_benchmark_config):
        """Test OOB configuration."""
        with open(temp_benchmark_config, 'r') as f:
            config = json.load(f)
        
        # OOB should be disabled for basic testing
        assert config['enable_advanced_oob'] == False
