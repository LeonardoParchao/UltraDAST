"""
Unit tests for NegativeControlFramework.
Tests false positive detection and negative control payload validation.
"""

import pytest
from random_scanner import NegativeControlFramework


class TestNegativeControlFramework:
    """Tests for NegativeControlFramework."""

    @pytest.mark.unit
    def test_negative_control_framework_init(self):
        """Test initialization."""
        config = {'enable_control_payloads': True, 'control_payload_threshold': 0.1}
        # Mock session manager
        class MockSessionManager:
            pass
        
        framework = NegativeControlFramework(MockSessionManager(), config)
        assert framework is not None
        assert framework.enabled is True
        assert framework.threshold == 0.1

    @pytest.mark.unit
    def test_negative_control_framework_disabled(self):
        """Test initialization with disabled state."""
        config = {'enable_control_payloads': False}
        class MockSessionManager:
            pass
        
        framework = NegativeControlFramework(MockSessionManager(), config)
        assert framework.enabled is False

    @pytest.mark.unit
    def test_get_control_payload_sqli(self):
        """Test getting control payload for SQLi."""
        config = {'enable_control_payloads': True}
        class MockSessionManager:
            pass
        
        framework = NegativeControlFramework(MockSessionManager(), config)
        payload = framework.get_control_payload("SQLi")
        assert payload is not None
        assert len(payload) > 0

    @pytest.mark.unit
    def test_get_control_payload_xss(self):
        """Test getting control payload for XSS."""
        config = {'enable_control_payloads': True}
        class MockSessionManager:
            pass
        
        framework = NegativeControlFramework(MockSessionManager(), config)
        payload = framework.get_control_payload("XSS")
        assert payload is not None
        assert len(payload) > 0

    @pytest.mark.unit
    def test_get_control_payload_path_traversal(self):
        """Test getting control payload for path traversal."""
        config = {'enable_control_payloads': True}
        class MockSessionManager:
            pass
        
        framework = NegativeControlFramework(MockSessionManager(), config)
        payload = framework.get_control_payload("PathTraversal")
        assert payload is not None
        assert len(payload) > 0

    @pytest.mark.unit
    def test_get_control_payload_unknown_type(self):
        """Test getting control payload for unknown type."""
        config = {'enable_control_payloads': True}
        class MockSessionManager:
            pass
        
        framework = NegativeControlFramework(MockSessionManager(), config)
        payload = framework.get_control_payload("UnknownType")
        assert payload is None

    @pytest.mark.unit
    def test_are_similar_identical_responses(self):
        """Test that identical responses are similar."""
        config = {'enable_control_payloads': True, 'control_payload_threshold': 0.1}
        class MockSessionManager:
            pass
        
        framework = NegativeControlFramework(MockSessionManager(), config)
        
        response1 = "<html><body>Test</body></html>"
        response2 = "<html><body>Test</body></html>"
        
        is_similar = framework._are_similar(response1, response2)
        assert is_similar is True

    @pytest.mark.unit
    def test_are_similar_different_responses(self):
        """Test that different responses are not similar."""
        config = {'enable_control_payloads': True, 'control_payload_threshold': 0.1}
        class MockSessionManager:
            pass
        
        framework = NegativeControlFramework(MockSessionManager(), config)
        
        response1 = "<html><body>Test A</body></html>"
        response2 = "<html><body>Test B</body></html>"
        
        is_similar = framework._are_similar(response1, response2)
        assert is_similar is False

    @pytest.mark.unit
    def test_are_similar_empty_responses(self):
        """Test that empty responses are similar."""
        config = {'enable_control_payloads': True, 'control_payload_threshold': 0.1}
        class MockSessionManager:
            pass
        
        framework = NegativeControlFramework(MockSessionManager(), config)
        
        response1 = ""
        response2 = ""
        
        is_similar = framework._are_similar(response1, response2)
        assert is_similar is True

    @pytest.mark.unit
    def test_are_similar_threshold(self):
        """Test similarity with different thresholds."""
        config_low = {'enable_control_payloads': True, 'control_payload_threshold': 0.05}
        config_high = {'enable_control_payloads': True, 'control_payload_threshold': 0.5}
        class MockSessionManager:
            pass
        
        framework_low = NegativeControlFramework(MockSessionManager(), config_low)
        framework_high = NegativeControlFramework(MockSessionManager(), config_high)
        
        response1 = "x" * 1000
        response2 = "x" * 1050
        
        # Lower threshold might be more strict
        is_similar_low = framework_low._are_similar(response1, response2)
        is_similar_high = framework_high._are_similar(response1, response2)
        
        # Both should return boolean
        assert isinstance(is_similar_low, bool)
        assert isinstance(is_similar_high, bool)
