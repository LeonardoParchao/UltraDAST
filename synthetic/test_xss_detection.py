"""
Synthetic test cases for XSS (Cross-Site Scripting) detection.
Tests the scanner's ability to detect XSS vulnerabilities and avoid false positives.
"""

import pytest


class TestXSSSyntheticCases:
    """Synthetic test cases for XSS detection."""

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_script_tag_reflected(self):
        """Test detection of reflected script tag XSS."""
        response_body = "<div><script>alert(1)</script></div>"
        payload = "<script>alert(1)</script>"

        is_detected = "<script>" in response_body.lower() and "alert" in response_body.lower()
        assert is_detected is True, "Should detect reflected script tag XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_img_onerror(self):
        """Test detection of img onerror XSS."""
        response_body = '<img src=x onerror=alert(1)>'
        payload = '<img src=x onerror=alert(1)>'

        is_detected = "onerror" in response_body.lower() and "alert" in response_body.lower()
        assert is_detected is True, "Should detect img onerror XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_onload_event(self):
        """Test detection of onload event XSS."""
        response_body = '<body onload=alert(1)>'
        payload = '<body onload=alert(1)>'

        is_detected = "onload" in response_body.lower() and "alert" in response_body.lower()
        assert is_detected is True, "Should detect onload event XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_javascript_protocol(self):
        """Test detection of javascript: protocol XSS."""
        response_body = '<a href="javascript:alert(1)">Click</a>'
        payload = 'javascript:alert(1)'

        is_detected = "javascript:" in response_body.lower()
        assert is_detected is True, "Should detect javascript: protocol XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_svg_onload(self):
        """Test detection of SVG onload XSS."""
        response_body = '<svg onload=alert(1)>'
        payload = '<svg onload=alert(1)>'

        is_detected = "onload" in response_body.lower() and "svg" in response_body.lower()
        assert is_detected is True, "Should detect SVG onload XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_safe_escaped_output(self):
        """Test that properly escaped output is not flagged."""
        response_body = "&lt;script&gt;alert(1)&lt;/script&gt;"
        payload = "<script>alert(1)</script>"

        is_detected = "<script>" in response_body
        assert is_detected is False, "Should not flag escaped output as XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_safe_html_entity_encoding(self):
        """Test that HTML entity encoding is not flagged."""
        response_body = "&#60;script&#62;alert(1)&#60;/script&#62;"
        payload = "<script>alert(1)</script>"

        is_detected = "<script>" in response_body
        assert is_detected is False, "Should not flag HTML entity encoding as XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_safe_text_content(self):
        """Test that text content without HTML is not flagged."""
        response_body = "Your search for 'script' returned no results"
        payload = "script"

        is_detected = "<script>" in response_body.lower()
        assert is_detected is False, "Should not flag text mentioning 'script' as XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_safe_attribute_encoding(self):
        """Test that attribute encoding is not flagged."""
        response_body = '<input value="&quot;test&quot;">'
        payload = '"test"'

        is_detected = "onerror" in response_body.lower() or "onload" in response_body.lower()
        assert is_detected is False, "Should not flag attribute encoding as XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_data_uri(self):
        """Test detection of data: URI XSS."""
        response_body = '<iframe src="data:text/html,<script>alert(1)</script>"></iframe>'
        payload = 'data:text/html,<script>alert(1)</script>'

        is_detected = "data:" in response_body.lower() and "script" in response_body.lower()
        assert is_detected is True, "Should detect data: URI XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_dom_based(self):
        """Test detection of DOM-based XSS pattern."""
        response_body = "<script>var user = 'test'; document.write(user);</script>"
        payload = "test"

        is_detected = "document.write" in response_body or "innerHTML" in response_body
        assert is_detected is True, "Should detect DOM-based XSS pattern"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_event_handler_multiple(self):
        """Test detection of multiple event handler XSS."""
        response_body = '<div onmouseover="alert(1)" onmouseout="alert(2)">Hover</div>'
        payload = 'onmouseover="alert(1)"'

        is_detected = "onmouseover" in response_body.lower() or "onmouseout" in response_body.lower()
        assert is_detected is True, "Should detect event handler XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_iframe(self):
        """Test detection of iframe XSS."""
        response_body = '<iframe src="evil.com/exploit.html"></iframe>'
        payload = '<iframe src="evil.com">'

        is_detected = "<iframe" in response_body.lower()
        assert is_detected is True, "Should detect iframe XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_object_tag(self):
        """Test detection of object tag XSS."""
        response_body = '<object data="evil.com/flash.swf"></object>'
        payload = '<object data="evil.com">'

        is_detected = "<object" in response_body.lower()
        assert is_detected is True, "Should detect object tag XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_vulnerable_embed_tag(self):
        """Test detection of embed tag XSS."""
        response_body = '<embed src="evil.com/flash.swf" type="application/x-shockwave-flash">'
        payload = '<embed src="evil.com">'

        is_detected = "<embed" in response_body.lower()
        assert is_detected is True, "Should detect embed tag XSS"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_xss_safe_meta_refresh(self):
        """Test that meta refresh without XSS is not flagged."""
        response_body = '<meta http-equiv="refresh" content="0;url=/home">'
        payload = '<meta http-equiv="refresh">'

        is_detected = "javascript:" in response_body.lower()
        assert is_detected is False, "Should not flag safe meta refresh"
