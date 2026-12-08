"""
Unit tests for utility functions in random_scanner.py.
Tests entropy calculation, URL masking, response normalization, etc.
"""

import pytest
from random_scanner import (
    calculate_shannon_entropy,
    is_likely_session_cookie,
    mask_url,
    to_normalized_response,
    NormalizedResponse
)


class TestShannonEntropy:
    """Tests for calculate_shannon_entropy function."""
    
    @pytest.mark.unit
    def test_empty_string_entropy(self):
        """Test that empty string returns 0 entropy."""
        assert calculate_shannon_entropy("") == 0.0
    
    @pytest.mark.unit
    def test_single_character_entropy(self):
        """Test that single character returns 0 entropy."""
        assert calculate_shannon_entropy("a") == 0.0
    
    @pytest.mark.unit
    def test_repeated_character_entropy(self):
        """Test that repeated characters return 0 entropy."""
        assert calculate_shannon_entropy("aaaaa") == 0.0
    
    @pytest.mark.unit
    def test_uniform_distribution_entropy(self):
        """Test entropy for uniform distribution (all characters unique)."""
        # For 4 unique characters, max entropy is log2(4) = 2.0
        entropy = calculate_shannon_entropy("abcd")
        assert abs(entropy - 2.0) < 0.01
    
    @pytest.mark.unit
    def test_binary_string_entropy(self):
        """Test entropy for binary string."""
        entropy = calculate_shannon_entropy("0101010101")
        # Should be close to 1.0 for balanced binary
        assert 0.9 < entropy < 1.1
    
    @pytest.mark.unit
    def test_hex_string_entropy(self):
        """Test entropy for hex string (session token format)."""
        entropy = calculate_shannon_entropy("a1b2c3d4e5f6g7h8")
        # Should be relatively high for random-looking hex
        assert entropy > 2.5
    
    @pytest.mark.unit
    def test_base64_string_entropy(self):
        """Test entropy for base64 string."""
        entropy = calculate_shannon_entropy("YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=")
        # Should be high for base64
        assert entropy > 2.5


class TestSessionCookieDetection:
    """Tests for is_likely_session_cookie function."""
    
    @pytest.mark.unit
    def test_empty_cookie(self):
        """Test that empty cookie returns False."""
        assert is_likely_session_cookie("") is False
    
    @pytest.mark.unit
    def test_short_cookie(self):
        """Test that short cookie (< 16 chars) returns False."""
        assert is_likely_session_cookie("abc123") is False
    
    @pytest.mark.unit
    def test_low_entropy_cookie(self):
        """Test that low entropy cookie returns False."""
        # Repeated pattern, low entropy
        assert is_likely_session_cookie("aaaaaaaaaaaaaaaa") is False
    
    @pytest.mark.unit
    def test_high_entropy_cookie(self):
        """Test that high entropy cookie returns True."""
        # Random-looking hex string
        assert is_likely_session_cookie("a1b2c3d4e5f67890abcdef1234567890") is True
    
    @pytest.mark.unit
    def test_base64_session_token(self):
        """Test detection of base64 session token."""
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        assert is_likely_session_cookie(token) is True
    
    @pytest.mark.unit
    def test_uuid_format(self):
        """Test detection of UUID format."""
        import uuid
        token = str(uuid.uuid4())
        assert is_likely_session_cookie(token) is True
    
    @pytest.mark.unit
    def test_md5_hash_format(self):
        """Test detection of MD5 hash format."""
        # 32 hex characters
        token = "5d41402abc4b2a76b9719d911017c592"
        assert is_likely_session_cookie(token) is True


class TestURLMasking:
    """Tests for mask_url function."""
    
    @pytest.mark.unit
    def test_empty_url(self):
        """Test that empty URL returns unchanged."""
        assert mask_url("") == ""
    
    @pytest.mark.unit
    def test_url_without_credentials(self):
        """Test that URL without credentials returns unchanged."""
        url = "http://proxy.com:8080"
        assert mask_url(url) == url
    
    @pytest.mark.unit
    def test_url_with_username_password(self):
        """Test that URL with credentials is masked."""
        url = "http://user:pass@proxy.com:8080"
        masked = mask_url(url)
        assert masked == "http://***:***@proxy.com:8080"
        assert "user" not in masked
        assert "pass" not in masked
    
    @pytest.mark.unit
    def test_url_with_complex_credentials(self):
        """Test that complex credentials are masked."""
        url = "https://admin:secret123@api.example.com:443/path"
        masked = mask_url(url)
        assert masked == "https://***:***@api.example.com:443/path"
        assert "admin" not in masked
        assert "secret123" not in masked
    
    @pytest.mark.unit
    def test_url_with_special_chars_in_credentials(self):
        """Test that special characters in credentials are handled."""
        url = "http://user@domain:p@ssw0rd@proxy.com:8080"
        masked = mask_url(url)
        assert "://" in masked
        assert "***:***@" in masked


class TestNormalizedResponse:
    """Tests for NormalizedResponse dataclass and to_normalized_response function."""
    
    @pytest.mark.unit
    def test_normalized_response_creation(self):
        """Test creating a NormalizedResponse directly."""
        resp = NormalizedResponse(
            status=200,
            headers={"Content-Type": "text/html"},
            cookies={"session": "abc123"},
            body=b"<html>test</html>",
            text="<html>test</html>",
            url="http://test.local",
            elapsed=0.5
        )
        assert resp.status == 200
        assert resp.headers["Content-Type"] == "text/html"
        assert resp.cookies["session"] == "abc123"
        assert resp.body == b"<html>test</html>"
        assert resp.text == "<html>test</html>"
        assert resp.url == "http://test.local"
        assert resp.elapsed == 0.5
    
    @pytest.mark.unit
    def test_to_normalized_response_from_dict(self):
        """Test converting dict response to NormalizedResponse."""
        dict_resp = {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "cookies": {"session": "xyz"},
            "content": '{"key": "value"}',
            "url": "http://test.local/api",
            "elapsed": 0.3
        }
        normalized = to_normalized_response(dict_resp)
        assert isinstance(normalized, NormalizedResponse)
        assert normalized.status == 200
        assert normalized.text == '{"key": "value"}'
        assert normalized.body == b'{"key": "value"}'
    
    @pytest.mark.unit
    def test_to_normalized_response_from_dict_with_text_field(self):
        """Test converting dict with 'text' field instead of 'content'."""
        dict_resp = {
            "status": 404,
            "headers": {},
            "cookies": {},
            "text": "Not Found",
            "url": "http://test.local/missing"
        }
        normalized = to_normalized_response(dict_resp)
        assert normalized.status == 404
        assert normalized.text == "Not Found"
    
    @pytest.mark.unit
    def test_to_normalized_response_already_normalized(self):
        """Test that NormalizedResponse is returned as-is."""
        original = NormalizedResponse(
            status=200,
            headers={},
            cookies={},
            body=b"test",
            text="test",
            url="http://test.local",
            elapsed=0.1
        )
        normalized = to_normalized_response(original)
        assert normalized is original
    
    @pytest.mark.unit
    def test_to_normalized_response_from_dict(self, sample_json_response_dict):
        """Test converting dict response to NormalizedResponse."""
        normalized = to_normalized_response(sample_json_response_dict)
        assert isinstance(normalized, NormalizedResponse)
        assert normalized.status == 200
        assert normalized.text == '{"key": "value"}'
    
    @pytest.mark.unit
    def test_to_normalized_response_fallback(self):
        """Test fallback for unknown response types."""
        # Pass an object that doesn't match any known type
        class UnknownResponse:
            pass
        
        normalized = to_normalized_response(UnknownResponse())
        assert isinstance(normalized, NormalizedResponse)
        assert normalized.status == 0
        assert normalized.text == ""
    
    @pytest.mark.unit
    def test_to_normalized_response_with_bytes_content(self):
        """Test handling of bytes content in dict."""
        dict_resp = {
            "status": 200,
            "headers": {},
            "cookies": {},
            "content": b"binary data",
            "url": "http://test.local"
        }
        normalized = to_normalized_response(dict_resp)
        assert normalized.body == b"binary data"
        assert normalized.text == "binary data"
    
    @pytest.mark.unit
    def test_to_normalized_response_default_values(self):
        """Test that default values are used for missing fields."""
        dict_resp = {"status": 200}
        normalized = to_normalized_response(dict_resp)
        assert normalized.status == 200
        assert normalized.headers == {}
        assert normalized.cookies == {}
        assert normalized.body == b''
        assert normalized.text == ''
        assert normalized.url == ""
        assert normalized.elapsed == 0.0
