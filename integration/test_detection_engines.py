"""
Integration tests for detection engines.
Tests interactions between scanner components for vulnerability detection.

NOTE: The RequestDeduplicator class was removed from random_scanner.py during refactoring.
Deduplication functionality is now handled by DiskBasedURLStorage, SessionStateManager, and the request cache.
The test_deduplication_with_detection test has been removed accordingly.
"""

import pytest
from random_scanner import are_responses_distinguishable, SQL_ERROR_PATTERN, to_normalized_response, NormalizedResponse


@pytest.mark.integration
class TestDetectionEngineIntegration:
    """Integration tests for detection engines."""
    
    @pytest.mark.integration
    def test_sql_error_detection_integration(self):
        """Test SQL error pattern detection integration."""
        # Test real SQL error pattern matching
        mysql_error = "You have an error in your SQL syntax"
        postgresql_error = "ERROR: syntax error at or near OR"
        oracle_error = "ORA-01756: quoted string not properly terminated"
        mssql_error = "Incorrect syntax near 'OR'"
        safe_response = "Operation completed successfully"
        
        # Should detect errors
        assert bool(SQL_ERROR_PATTERN.search(mysql_error)) is True
        assert bool(SQL_ERROR_PATTERN.search(postgresql_error)) is True
        assert bool(SQL_ERROR_PATTERN.search(oracle_error)) is True
        assert bool(SQL_ERROR_PATTERN.search(mssql_error)) is True
        
        # Should not flag safe response
        assert bool(SQL_ERROR_PATTERN.search(safe_response)) is False
    
    @pytest.mark.integration
    def test_response_distinguishability_integration(self):
        """Test response distinguishability integration."""
        # Test real response comparison logic
        identical_resp = "<html><body>Test content</body></html>"
        different_resp1 = "<html><body>Different content</body></html>"
        different_resp2 = "Short"
        
        # Identical responses should not be distinguishable
        assert are_responses_distinguishable(identical_resp, identical_resp, threshold=0.1) is False
        
        # Different responses should be distinguishable
        assert are_responses_distinguishable(identical_resp, different_resp1, threshold=0.1) is True
        assert are_responses_distinguishable(identical_resp, different_resp2, threshold=0.1) is True


@pytest.mark.integration
class TestResponseNormalizationIntegration:
    """Integration tests for response normalization across components."""
    
    @pytest.mark.integration
    def test_response_normalization_consistency(self):
        """Test that response normalization is consistent across components."""
        from random_scanner import to_normalized_response, NormalizedResponse
        
        # Test dict response
        dict_resp = {
            "status": 200,
            "headers": {"Content-Type": "text/html"},
            "cookies": {"session": "abc"},
            "content": "<html>test</html>",
            "url": "http://test.com"
        }
        
        normalized1 = to_normalized_response(dict_resp)
        normalized2 = to_normalized_response(dict_resp)
        
        # Should produce identical results
        assert normalized1.status == normalized2.status
        assert normalized1.text == normalized2.text
        assert normalized1.url == normalized2.url
