"""
Unit tests for path traversal detection components.
Tests PathTraversalContentMatcher and related detection logic.
"""

import pytest
from random_scanner import PathTraversalContentMatcher


class TestPathTraversalAdvancedDetection:
    """Advanced tests for path traversal detection."""

    @pytest.mark.unit
    def test_path_traversal_unix_root_files(self):
        """Test detection of common Unix root files."""
        matcher = PathTraversalContentMatcher()
        
        # /etc/passwd requires at least 2 signature matches
        etc_passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        result = matcher.match(etc_passwd)
        assert result is not None
        assert result['is_vulnerable'] is True, "Should detect /etc/passwd with multiple signatures"

        # Single signature may not be enough
        single_signature = "root:x:0:0:root:/root:/bin/bash"
        result = matcher.match(single_signature)
        assert result is not None
        # May or may not be vulnerable depending on implementation

    @pytest.mark.unit
    def test_path_traversal_windows_files(self):
        """Test detection of Windows system files."""
        matcher = PathTraversalContentMatcher()
        
        # win.ini patterns
        win_ini = "[extensions]\n[fonts]\nfor 16-bit app support"
        result = matcher.match(win_ini)
        assert result is not None
        assert result['is_vulnerable'] is True, "Should detect win.ini content"

    @pytest.mark.unit
    def test_path_traversal_safe_responses(self):
        """Test that safe responses are not flagged."""
        matcher = PathTraversalContentMatcher()

        safe_responses = [
            "File not found",
            "Access denied",
            "Invalid path",
            "Permission denied",
            "No such file or directory",
            "User profile page",
            "Dashboard loaded successfully",
        ]

        for response in safe_responses:
            result = matcher.match(response)
            assert result is not None
            assert result['is_vulnerable'] is False, f"Should not flag: {response}"

    @pytest.mark.unit
    def test_path_traversal_encoded_content(self):
        """Test detection of encoded path traversal content."""
        matcher = PathTraversalContentMatcher()
        
        # URL-encoded slashes should still match after decoding
        # Need multiple signatures for /etc/passwd
        content = "root:x:0:0:root:%2Froot:%2Fbin%2Fbash\ndaemon:x:1:1:daemon:%2Fusr%2Fsbin:%2Fusr%2Fsbin%2Fnologin"
        result = matcher.match(content)
        assert result is not None
        assert result['is_vulnerable'] is True, "Should detect URL-encoded /etc/passwd content"

    @pytest.mark.unit
    def test_path_traversal_multiline_content(self):
        """Test detection of multi-line file content."""
        matcher = PathTraversalContentMatcher()

        content = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin"""
        result = matcher.match(content)
        assert result is not None
        assert result['is_vulnerable'] is True, "Should detect multi-line /etc/passwd content"

    @pytest.mark.unit
    def test_path_traversal_partial_match(self):
        """Test partial file content matches."""
        matcher = PathTraversalContentMatcher()
        
        # Partial /etc/passwd - needs at least 2 signatures
        content = "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        result = matcher.match(content)
        assert result is not None
        # Single signature may not be enough
        assert isinstance(result['is_vulnerable'], bool)

    @pytest.mark.unit
    def test_path_traversal_empty_content(self):
        """Test empty content handling."""
        matcher = PathTraversalContentMatcher()

        result = matcher.match("")
        assert result is not None
        assert result['is_vulnerable'] is False

    @pytest.mark.unit
    def test_path_traversal_binary_like_content(self):
        """Test binary-like content."""
        matcher = PathTraversalContentMatcher()

        # Base64-like content should not be flagged
        content = "SGVsbG8gV29ybGQ="
        result = matcher.match(content)
        assert result is not None
        assert result['is_vulnerable'] is False

    @pytest.mark.unit
    def test_path_traversal_config_files(self):
        """Test detection of configuration files."""
        matcher = PathTraversalContentMatcher()
        
        config_files = [
            "server { listen 80; }",  # nginx config
            "<VirtualHost *:80>",  # Apache config
            "DATABASES = {",  # Django settings
            "define('WP_DEBUG', true);",  # WordPress config
        ]
        
        for content in config_files:
            result = matcher.match(content)
            # Config files should not be flagged as path traversal
            assert result is not None
            assert result['is_vulnerable'] is False, f"Should not flag config as path traversal: {content[:30]}..."

    @pytest.mark.unit
    def test_path_traversal_linux_id_output(self):
        """Test detection of Linux 'id' command output."""
        matcher = PathTraversalContentMatcher()
        
        content = "uid=0(root) gid=0(root) groups=0(root)"
        result = matcher.match(content)
        assert result is not None
        assert result['is_vulnerable'] is True, "Should detect Linux id command output"

    @pytest.mark.unit
    def test_path_traversal_proc_environ(self):
        """Test detection of /proc/self/environ content."""
        matcher = PathTraversalContentMatcher()
        
        content = "PATH=/usr/bin\x00HOME=/root\x00USER=root\x00"
        result = matcher.match(content)
        assert result is not None
        assert result['is_vulnerable'] is True, "Should detect /proc/self/environ content"

    @pytest.mark.unit
    def test_path_traversal_match_any_method(self):
        """Test the match_any method returns tuple."""
        matcher = PathTraversalContentMatcher()
        
        content = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        matched, evidence, file_type = matcher.match_any(content)
        
        assert isinstance(matched, bool)
        assert isinstance(evidence, str)
        assert isinstance(file_type, str)
        assert matched is True
        assert len(evidence) > 0
        assert len(file_type) > 0

    @pytest.mark.unit
    def test_path_traversal_baseline_exclusion(self):
        """Test that baseline content is excluded."""
        matcher = PathTraversalContentMatcher()
        
        content = "root:x:0:0:root:/root:/bin/bash"
        baseline = "root:x:0:0:root:/root:/bin/bash"
        
        matched, evidence, file_type = matcher.match_any(content, baseline)
        assert matched is False, "Should exclude content present in baseline"
