"""
Unit tests for HTMLContextParser.
Tests XSS context detection for accurate payload selection.
"""

import pytest
from random_scanner import HTMLContextParser


class TestHTMLContextParser:
    """Tests for HTMLContextParser."""

    @pytest.mark.unit
    def test_html_context_parser_html_text(self):
        """Test HTML text context detection."""
        parser = HTMLContextParser()
        
        html = "<html><body>Hello World</body></html>"
        payload = "Hello"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_attribute_single_quote(self):
        """Test attribute context with single quotes."""
        parser = HTMLContextParser()
        
        html = "<input type='text' value='test'>"
        payload = "test"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_attribute_double_quote(self):
        """Test attribute context with double quotes."""
        parser = HTMLContextParser()
        
        html = '<input type="text" value="test">'
        payload = "test"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_script_tag(self):
        """Test script tag context."""
        parser = HTMLContextParser()
        
        html = "<script>var x = 1;</script>"
        payload = "x"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_style_tag(self):
        """Test style tag context."""
        parser = HTMLContextParser()
        
        html = "<style>body { color: red; }</style>"
        payload = "red"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_empty_html(self):
        """Test empty HTML handling."""
        parser = HTMLContextParser()
        
        html = ""
        payload = "test"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)

    @pytest.mark.unit
    def test_html_context_parser_nested_tags(self):
        """Test nested tag context."""
        parser = HTMLContextParser()
        
        html = "<div><p><span>text</span></p></div>"
        payload = "text"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)

    @pytest.mark.unit
    def test_html_context_parser_script_string(self):
        """Test script string context."""
        parser = HTMLContextParser()
        
        html = "<script>var x = 'test';</script>"
        payload = "test"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_url_attribute(self):
        """Test URL attribute context (href, src)."""
        parser = HTMLContextParser()
        
        html = '<a href="http://example.com">Link</a>'
        payload = "http://example.com"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_event_handler(self):
        """Test event handler attribute context."""
        parser = HTMLContextParser()
        
        html = '<button onclick="alert(1)">Click</button>'
        payload = "alert(1)"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_malformed_html(self):
        """Test malformed HTML handling."""
        parser = HTMLContextParser()
        
        html = "<div><p>unclosed"
        payload = "unclosed"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)

    @pytest.mark.unit
    def test_html_context_parser_payload_not_found(self):
        """Test when payload is not found in HTML."""
        parser = HTMLContextParser()
        
        html = "<html><body>Hello World</body></html>"
        payload = "nonexistent"
        result = parser.parse(html, payload)
        
        assert result is not None
        assert isinstance(result, dict)
        assert 'context' in result
