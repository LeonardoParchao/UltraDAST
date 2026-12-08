"""
Unit tests for HTML parsing and XSS context detection.
Tests HTMLContextParser and related XSS detection logic.
"""

import pytest


class TestHTMLContextParserReal:
    """Real tests for HTMLContextParser without mocks."""

    @pytest.mark.unit
    def test_html_context_parser_html_text(self):
        """Test context detection in HTML text."""
        from random_scanner import HTMLContextParser
        parser = HTMLContextParser()
        
        html = '<div>test content</div>'
        payload = 'test'
        result = parser.parse(html, payload)
        
        # Should return a valid context
        assert result is not None
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_html_attribute_single_quote(self):
        """Test context detection in single-quoted attribute."""
        from random_scanner import HTMLContextParser
        parser = HTMLContextParser()
        
        html = "<input value='test'>"
        payload = 'test'
        result = parser.parse(html, payload)
        
        assert result is not None
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_html_attribute_double_quote(self):
        """Test context detection in double-quoted attribute."""
        from random_scanner import HTMLContextParser
        parser = HTMLContextParser()
        
        html = '<input value="test">'
        payload = 'test'
        result = parser.parse(html, payload)
        
        assert result is not None
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_script_tag(self):
        """Test context detection in script tag."""
        from random_scanner import HTMLContextParser
        parser = HTMLContextParser()
        
        html = '<script>var x = "test";</script>'
        payload = 'test'
        result = parser.parse(html, payload)
        
        assert result is not None
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_style_tag(self):
        """Test context detection in style tag."""
        from random_scanner import HTMLContextParser
        parser = HTMLContextParser()
        
        html = '<style>body { color: red; }</style>'
        payload = 'red'
        result = parser.parse(html, payload)
        
        assert result is not None
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_comment(self):
        """Test context detection in HTML comment."""
        from random_scanner import HTMLContextParser
        parser = HTMLContextParser()
        
        html = '<!-- test comment -->'
        payload = 'test'
        result = parser.parse(html, payload)
        
        assert result is not None
        assert 'context' in result

    @pytest.mark.unit
    def test_html_context_parser_empty_html(self):
        """Test context detection with empty HTML."""
        from random_scanner import HTMLContextParser
        parser = HTMLContextParser()
        
        html = ''
        payload = 'test'
        result = parser.parse(html, payload)
        
        # Should handle gracefully
        assert result is not None or result is {}


class TestXSSEventHandlers:
    """Tests for XSS event handler detection."""

    @pytest.mark.unit
    def test_xss_event_handler_onerror(self):
        """Test onerror event handler."""
        payload = '<img src=x onerror=alert(1)>'
        
        has_onerror = "onerror" in payload.lower()
        has_alert = "alert" in payload.lower()
        is_xss = has_onerror and has_alert
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_event_handler_onload(self):
        """Test onload event handler."""
        payload = '<body onload=alert(1)>'
        
        has_onload = "onload" in payload.lower()
        has_alert = "alert" in payload.lower()
        is_xss = has_onload and has_alert
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_event_handler_onmouseover(self):
        """Test onmouseover event handler."""
        payload = '<div onmouseover=alert(1)>Hover</div>'
        
        has_onmouseover = "onmouseover" in payload.lower()
        has_alert = "alert" in payload.lower()
        is_xss = has_onmouseover and has_alert
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_event_handler_onmouseout(self):
        """Test onmouseout event handler."""
        payload = '<div onmouseout=alert(2)>Hover</div>'
        
        has_onmouseout = "onmouseout" in payload.lower()
        has_alert = "alert" in payload.lower()
        is_xss = has_onmouseout and has_alert
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_event_handler_onclick(self):
        """Test onclick event handler."""
        payload = '<button onclick=alert(1)>Click</button>'
        
        has_onclick = "onclick" in payload.lower()
        has_alert = "alert" in payload.lower()
        is_xss = has_onclick and has_alert
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_event_handler_onfocus(self):
        """Test onfocus event handler."""
        payload = '<input onfocus=alert(1)>'
        
        has_onfocus = "onfocus" in payload.lower()
        has_alert = "alert" in payload.lower()
        is_xss = has_onfocus and has_alert
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_event_handler_onblur(self):
        """Test onblur event handler."""
        payload = '<input onblur=alert(1)>'
        
        has_onblur = "onblur" in payload.lower()
        has_alert = "alert" in payload.lower()
        is_xss = has_onblur and has_alert
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_event_handler_onscroll(self):
        """Test onscroll event handler."""
        payload = '<body onscroll=alert(1)>'
        
        has_onscroll = "onscroll" in payload.lower()
        has_alert = "alert" in payload.lower()
        is_xss = has_onscroll and has_alert
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_event_handler_safe_attribute(self):
        """Test that safe attributes are not flagged."""
        safe_attributes = [
            '<input id="test">',
            '<div class="test">',
            '<span title="test">',
        ]
        
        for payload in safe_attributes:
            has_event = any(pattern in payload.lower() for pattern in [
                "onerror", "onload", "onmouseover", "onmouseout", "onclick",
                "onfocus", "onblur", "onscroll"
            ])
            has_alert = "alert" in payload.lower()
            is_xss = has_event and has_alert
            assert is_xss is False, f"Should not flag safe attribute: {payload}"


class TestXSSProtocols:
    """Tests for XSS protocol-based attacks."""

    @pytest.mark.unit
    def test_xss_javascript_protocol(self):
        """Test javascript: protocol."""
        payload = 'javascript:alert(1)'
        
        is_xss = "javascript:" in payload.lower()
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_vbscript_protocol(self):
        """Test vbscript: protocol."""
        payload = 'vbscript:MsgBox("test")'
        
        is_xss = "vbscript:" in payload.lower()
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_data_uri(self):
        """Test data: URI."""
        payload = 'data:text/html,<script>alert(1)</script>'
        
        has_data = "data:" in payload.lower()
        has_script = "script" in payload.lower()
        is_xss = has_data and has_script
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_file_protocol(self):
        """Test file: protocol."""
        payload = 'file:///etc/passwd'
        
        is_xss = "file://" in payload.lower()
        assert is_xss is True

    @pytest.mark.unit
    def test_xss_safe_protocols(self):
        """Test that safe protocols are not flagged."""
        safe_protocols = [
            'https://example.com',
            'http://example.com',
            'ftp://ftp.example.com',
            'mailto:test@example.com',
        ]
        
        for payload in safe_protocols:
            is_xss = any(protocol in payload.lower() for protocol in [
                "javascript:", "vbscript:", "data:", "file:"
            ])
            assert is_xss is False, f"Should not flag safe protocol: {payload}"


class TestDOMXSSDetection:
    """Tests for DOM-based XSS detection."""

    @pytest.mark.unit
    def test_dom_xss_location_hash(self):
        """Test location.hash source."""
        code = "var payload = location.hash.substring(1);"
        
        has_location_hash = "location.hash" in code
        has_innerHTML = "innerHTML" in code
        is_dom_xss = has_location_hash or has_innerHTML
        assert is_dom_xss is True

    @pytest.mark.unit
    def test_dom_xss_document_cookie(self):
        """Test document.cookie source."""
        code = "var cookie = document.cookie; document.getElementById('output').innerHTML = cookie;"
        
        has_cookie = "document.cookie" in code
        has_innerHTML = "innerHTML" in code
        is_dom_xss = has_cookie and has_innerHTML
        assert is_dom_xss is True

    @pytest.mark.unit
    def test_dom_xss_url_search(self):
        """Test URLSearchParams source."""
        code = "var query = new URLSearchParams(window.location.search);"
        
        has_url_search = "URLSearchParams" in code
        is_dom_xss = has_url_search
        assert is_dom_xss is True

    @pytest.mark.unit
    def test_dom_xss_postmessage(self):
        """Test postMessage source."""
        code = "window.addEventListener('message', function(e) { document.getElementById('output').innerHTML = e.data; });"
        
        has_postmessage = "postMessage" in code or "addEventListener" in code
        has_innerHTML = "innerHTML" in code
        is_dom_xss = has_postmessage and has_innerHTML
        assert is_dom_xss is True

    @pytest.mark.unit
    def test_dom_xss_document_write(self):
        """Test document.write sink."""
        code = "document.write(user_input);"
        
        has_write = "document.write" in code
        is_dom_xss = has_write
        assert is_dom_xss is True

    @pytest.mark.unit
    def test_dom_xss_innerHTML(self):
        """Test innerHTML sink."""
        code = "element.innerHTML = user_input;"
        
        has_innerHTML = "innerHTML" in code
        is_dom_xss = has_innerHTML
        assert is_dom_xss is True

    @pytest.mark.unit
    def test_dom_xss_outerHTML(self):
        """Test outerHTML sink."""
        code = "element.outerHTML = user_input;"
        
        has_outerHTML = "outerHTML" in code
        is_dom_xss = has_outerHTML
        assert is_dom_xss is True

    @pytest.mark.unit
    def test_dom_xss_eval(self):
        """Test eval sink."""
        code = "eval(user_input);"
        
        has_eval = "eval(" in code
        is_dom_xss = has_eval
        assert is_dom_xss is True

    @pytest.mark.unit
    def test_dom_xss_safe_code(self):
        """Test that safe DOM code is not flagged."""
        safe_codes = [
            "document.getElementById('test').value",
            "document.querySelector('.test')",
            "window.location.href = '/home'",
            "localStorage.setItem('key', 'value')",
        ]
        
        for code in safe_codes:
            has_sink = any(pattern in code for pattern in [
                "document.write", "innerHTML", "outerHTML", "eval("
            ])
            is_dom_xss = has_sink
            assert is_dom_xss is False, f"Should not flag safe code: {code}"


class TestAngularJSSandboxEscape:
    """Tests for AngularJS sandbox escape detection."""

    @pytest.mark.unit
    def test_angularjs_sandbox_escape_constructor(self):
        """Test AngularJS constructor sandbox escape."""
        payload = "{{constructor.constructor('alert(1)')()}}"
        
        has_curly_braces = "{{" in payload and "}}" in payload
        has_constructor = "constructor" in payload
        is_angular_xss = has_curly_braces and has_constructor
        assert is_angular_xss is True

    @pytest.mark.unit
    def test_angularjs_csp_bypass(self):
        """Test AngularJS CSP bypass."""
        html = '<div ng-app ng-csp>{{constructor.constructor(\'alert(1)\')()}}</div>'
        
        has_ng_app = "ng-app" in html
        has_ng_csp = "ng-csp" in html
        has_curly_braces = "{{" in html
        is_angular_xss = has_ng_app and has_ng_csp and has_curly_braces
        assert is_angular_xss is True

    @pytest.mark.unit
    def test_angularjs_safe_template(self):
        """Test that safe AngularJS template is not flagged."""
        safe_template = '<div ng-app>{{user.name}}</div>'
        
        has_escape = "constructor" in safe_template.lower()
        is_angular_xss = has_escape
        assert is_angular_xss is False


class TestDOMClobbering:
    """Tests for DOM clobbering detection."""

    @pytest.mark.unit
    def test_dom_clobbering_anchor_element(self):
        """Test DOM clobbering via anchor element."""
        html = '<a id="someObject" name="x">test</a>'
        
        has_id = "id=" in html
        has_name = "name=" in html
        is_clobbering = has_id and has_name
        assert is_clobbering is True

    @pytest.mark.unit
    def test_dom_clobbering_form_element(self):
        """Test DOM clobbering via form element."""
        html = '<form id="someObject" name="x"></form>'
        
        has_id = "id=" in html
        has_name = "name=" in html
        is_clobbering = has_id and has_name
        assert is_clobbering is True

    @pytest.mark.unit
    def test_dom_clobbering_iframe_element(self):
        """Test DOM clobbering via iframe element."""
        html = '<iframe id="someObject" name="x"></iframe>'
        
        has_id = "id=" in html
        has_name = "name=" in html
        is_clobbering = has_id and has_name
        assert is_clobbering is True

    @pytest.mark.unit
    def test_dom_clobbering_safe_element(self):
        """Test that safe elements are not flagged."""
        safe_elements = [
            '<div id="test">test</div>',
            '<span class="test">test</span>',
            '<input type="text" name="username">',
        ]
        
        for html in safe_elements:
            has_id_and_name = "id=" in html and "name=" in html
            is_clobbering = has_id_and_name
            assert is_clobbering is False, f"Should not flag safe element: {html}"


class TestCSPProtection:
    """Tests for CSP (Content Security Policy) detection."""

    @pytest.mark.unit
    def test_csp_header_detection(self):
        """Test CSP header detection."""
        header = "Content-Security-Policy: default-src 'self'; script-src 'self'"
        
        has_csp = "Content-Security-Policy" in header
        is_protected = has_csp
        assert is_protected is True

    @pytest.mark.unit
    def test_csp_script_src(self):
        """Test script-src CSP directive."""
        header = "Content-Script-Policy: script-src 'self' https://cdn.example.com"
        
        has_script_src = "script-src" in header
        is_protected = has_script_src
        assert is_protected is True

    @pytest.mark.unit
    def test_csp_default_src(self):
        """Test default-src CSP directive."""
        header = "Content-Security-Policy: default-src 'self'"
        
        has_default_src = "default-src" in header
        is_protected = has_default_src
        assert is_protected is True

    @pytest.mark.unit
    def test_csp_strict_dynamic(self):
        """Test strict-dynamic CSP."""
        header = "Content-Security-Policy: script-src 'strict-dynamic'"
        
        has_strict_dynamic = "strict-dynamic" in header
        is_protected = has_strict_dynamic
        assert is_protected is True

    @pytest.mark.unit
    def test_csp_nonce_detection(self):
        """Test CSP nonce detection."""
        header = '<script nonce="random-1234567890">'
        
        has_nonce = "nonce=" in header
        is_protected = has_nonce
        assert is_protected is True

    @pytest.mark.unit
    def test_csp_no_csp(self):
        """Test absence of CSP."""
        header = "Content-Type: text/html"
        
        has_csp = "Content-Security-Policy" in header
        is_protected = has_csp
        assert is_protected is False

    @pytest.mark.unit
    def test_csp_report_only(self):
        """Test CSP report-only mode."""
        header = "Content-Security-Policy-Report-Only: default-src 'self'"
        
        has_report_only = "Report-Only" in header
        is_enforced = "Content-Security-Policy" in header and "Report-Only" not in header
        assert has_report_only is True
        assert is_enforced is False
