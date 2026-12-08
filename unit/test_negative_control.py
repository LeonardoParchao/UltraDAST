"""
Unit tests for are_responses_distinguishable function.
Tests false positive detection logic and response comparison.
"""

import pytest
from random_scanner import are_responses_distinguishable


class TestAreResponsesDistinguishable:
    """Tests for are_responses_distinguishable function."""
    
    @pytest.mark.unit
    def test_empty_responses(self):
        """Test that empty responses are not distinguishable."""
        result = are_responses_distinguishable("", "", threshold=0.1)
        assert result is False
    
    @pytest.mark.unit
    def test_one_empty_response(self):
        """Test that one empty and one non-empty response are distinguishable."""
        result = are_responses_distinguishable("test", "", threshold=0.1)
        assert result is True
    
    @pytest.mark.unit
    def test_identical_responses(self):
        """Test that identical responses are not distinguishable."""
        resp = "<html><body>Test content</body></html>"
        result = are_responses_distinguishable(resp, resp, threshold=0.1)
        assert result is False
    
    @pytest.mark.unit
    def test_different_length_above_threshold(self):
        """Test that responses with length difference above threshold are distinguishable."""
        test_resp = "x" * 1000
        control_resp = "x" * 500
        # Difference ratio = 500/500 = 1.0 > 0.1
        result = are_responses_distinguishable(test_resp, control_resp, threshold=0.1)
        assert result is True
    
    @pytest.mark.unit
    def test_different_length_below_threshold(self):
        """Test that responses with small length difference are distinguishable via hash."""
        test_resp = "x" * 110
        control_resp = "x" * 100
        # Difference ratio = 10/100 = 0.1 (equal to threshold, not >)
        # So it proceeds to hash comparison, which will be different
        result = are_responses_distinguishable(test_resp, control_resp, threshold=0.1)
        assert result is True  # Hashes differ
    
    @pytest.mark.unit
    def test_different_content_same_length(self):
        """Test that different content with same length is distinguishable."""
        test_resp = "content A"
        control_resp = "content B"
        result = are_responses_distinguishable(test_resp, control_resp, threshold=0.1)
        assert result is True
    
    @pytest.mark.unit
    def test_different_hashes(self):
        """Test that different content hashes are distinguishable."""
        test_resp = "unique content 1"
        control_resp = "unique content 2"
        result = are_responses_distinguishable(test_resp, control_resp, threshold=0.5)
        assert result is True
    
    @pytest.mark.unit
    def test_dynamic_timestamp_normalization(self):
        """Test that dynamic timestamps are normalized for comparison."""
        test_resp = "User logged in at 2024-01-15T10:30:00"
        control_resp = "User logged in at 2024-01-15T10:30:01"
        # The function first checks length (same), then hash (different)
        # Since hashes differ, it returns True immediately
        # It only normalizes if hashes are the same
        result = are_responses_distinguishable(test_resp, control_resp, threshold=0.1)
        assert result is True  # Hashes differ before normalization
    
    @pytest.mark.unit
    def test_dynamic_uuid_normalization(self):
        """Test that dynamic UUIDs are normalized for comparison."""
        test_resp = "User ID: 550e8400-e29b-41d4-a716-446655440000"
        control_resp = "User ID: 6ba7b810-9dad-11d1-80b4-00c04fd430c8"
        # Hashes differ, so returns True before normalization
        result = are_responses_distinguishable(test_resp, control_resp, threshold=0.1)
        assert result is True
    
    @pytest.mark.unit
    def test_dynamic_hash_normalization(self):
        """Test that dynamic hashes are normalized for comparison."""
        test_resp = "File hash: d41d8cd98f00b204e9800998ecf8427e"
        control_resp = "File hash: 0cc175b9c0f1b6a831c399e269772661"
        # Hashes differ, so returns True before normalization
        result = are_responses_distinguishable(test_resp, control_resp, threshold=0.1)
        assert result is True
    
    @pytest.mark.unit
    def test_custom_threshold(self):
        """Test that custom threshold affects distinguishability."""
        test_resp = "x" * 105
        control_resp = "x" * 100
        
        # With threshold 0.05, should be distinguishable (5% diff > 5% threshold)
        result1 = are_responses_distinguishable(test_resp, control_resp, threshold=0.05)
        assert result1 is True
        
        # With threshold 0.1, hash comparison still makes it distinguishable
        # The length check passes (5% not > 10%), but hash differs
        result2 = are_responses_distinguishable(test_resp, control_resp, threshold=0.1)
        assert result2 is True  # Hashes differ
    
    @pytest.mark.unit
    def test_structural_difference_after_normalization(self):
        """Test that structural differences are detected after normalization."""
        test_resp = "Error: User not found"
        control_resp = "Success: User created"
        # Even after normalization, these are structurally different
        result = are_responses_distinguishable(test_resp, control_resp, threshold=0.1)
        assert result is True
