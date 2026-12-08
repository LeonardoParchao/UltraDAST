"""
Unit tests for RequestDeduplicator class.

NOTE: This test file is DISABLED because the RequestDeduplicator class was removed
from random_scanner.py during codebase refactoring.

Deduplication functionality is now handled by:
- DiskBasedURLStorage (for URL/crawl deduplication)
- SessionStateManager (for session state management)
- The request cache in SessionManager

If deduplication functionality needs to be tested, new tests should be written
for the actual classes that now handle this functionality.

This file is kept as a stub for reference in case the functionality is restored
or if new equivalent tests need to be written.
"""

import pytest

# All tests are skipped due to class removal
@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestRequestDeduplicatorInit:
    """Tests for RequestDeduplicator initialization - DISABLED."""
    pass

@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestURLNormalization:
    """Tests for URL normalization - DISABLED."""
    pass

@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestHeaderNormalization:
    """Tests for header normalization - DISABLED."""
    pass

@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestBodyNormalization:
    """Tests for body normalization - DISABLED."""
    pass

@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestCookieNormalization:
    """Tests for cookie normalization - DISABLED."""
    pass

@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestRequestSignature:
    """Tests for request signature generation - DISABLED."""
    pass

@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestResponseSignature:
    """Tests for response signature generation - DISABLED."""
    pass

@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestDuplicateDetection:
    """Tests for duplicate request/response detection - DISABLED."""
    pass

@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestStatistics:
    """Tests for statistics tracking - DISABLED."""
    pass

@pytest.mark.skip(reason="RequestDeduplicator class removed from random_scanner.py")
class TestCacheClearing:
    """Tests for cache clearing - DISABLED."""
    pass
