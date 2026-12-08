"""
Unit tests for new vulnerability detectors (Phase 4)
"""
import pytest
import asyncio
from random_scanner import (
    FileUploadDetector,
    LFI_RFIDetector,
    HostHeaderDetector,
    HTTPParameterPollutionDetector,
    HTTPResponseSplittingDetector,
    EmailHeaderInjectionDetector,
    FormatStringDetector,
    ReDoSDetector,
    TLSSSLDetector,
    ClickjackingDetector,
    DirectoryListingDetector,
    APIDetector,
    BusinessLogicDetector,
    CryptographicDetector,
    SecurityHeaderDetector,
    DependencyVulnDetector,
    TOCTOUDetector,
    InformationDisclosureDetector,
    PayloadLoader,
)


class TestPayloadLoader:
    """Test PayloadLoader utility."""
    
    def test_load_inline_payloads(self):
        """Test loading inline payloads from PAYLOADS dict."""
        loader = PayloadLoader()
        payloads = loader.load("XSS")
        assert isinstance(payloads, list)
        assert len(payloads) > 0
    
    def test_load_external_payloads(self):
        """Test loading payloads from external JSON files."""
        loader = PayloadLoader()
        payloads = loader.load("file_upload")
        assert isinstance(payloads, list)
    
    def test_load_subcategory(self):
        """Test loading specific subcategory."""
        loader = PayloadLoader()
        payloads = loader.load_subcategory("file_upload", "executable_files")
        assert isinstance(payloads, list)
    
    def test_caching(self):
        """Test payload caching."""
        loader = PayloadLoader()
        # First load
        payloads1 = loader.load("XSS")
        # Second load (should be cached)
        payloads2 = loader.load("XSS")
        assert payloads1 == payloads2


class TestFileUploadDetector:
    """Test FileUploadDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"file_upload_testing_enabled": True}
        detector = FileUploadDetector(config)
        assert detector.enabled is True
    
    @pytest.mark.asyncio
    async def test_detect_upload_endpoints_no_html(self):
        config = {"file_upload_detection_enabled": True}
        detector = FileUploadDetector(config)
        findings = await detector.detect_upload_endpoints("http://example.com", "", [])
        assert findings == []


class TestLFI_RFIDetector:
    """Test LFI_RFIDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"lfi_rfi_testing_enabled": True}
        detector = LFI_RFIDetector(config)
        assert detector.enabled is True


class TestHostHeaderDetector:
    """Test HostHeaderDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"host_header_testing_enabled": True}
        detector = HostHeaderDetector(config)
        assert detector.enabled is True


class TestHTTPParameterPollutionDetector:
    """Test HTTPParameterPollutionDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"http_parameter_pollution_enabled": True}
        detector = HTTPParameterPollutionDetector(config)
        assert detector.enabled is True


class TestHTTPResponseSplittingDetector:
    """Test HTTPResponseSplittingDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"http_response_splitting_enabled": True}
        detector = HTTPResponseSplittingDetector(config)
        assert detector.enabled is True


class TestEmailHeaderInjectionDetector:
    """Test EmailHeaderInjectionDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"email_injection_testing_enabled": True}
        detector = EmailHeaderInjectionDetector(config)
        assert detector.enabled is True


class TestFormatStringDetector:
    """Test FormatStringDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"format_string_testing_enabled": True}
        detector = FormatStringDetector(config)
        assert detector.enabled is True


class TestReDoSDetector:
    """Test ReDoSDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"regex_dos_testing_enabled": True}
        detector = ReDoSDetector(config)
        assert detector.enabled is True


class TestTLSSSLDetector:
    """Test TLSSSLDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"tls_ssl_testing_enabled": True}
        detector = TLSSSLDetector(config)
        assert detector.enabled is True


class TestClickjackingDetector:
    """Test ClickjackingDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"clickjacking_testing_enabled": True}
        detector = ClickjackingDetector(config)
        assert detector.enabled is True


class TestDirectoryListingDetector:
    """Test DirectoryListingDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"directory_listing_testing_enabled": True}
        detector = DirectoryListingDetector(config)
        assert detector.enabled is True


class TestAPIDetector:
    """Test APIDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"api_testing_enabled": True}
        detector = APIDetector(config)
        assert detector.enabled is True


class TestBusinessLogicDetector:
    """Test BusinessLogicDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"business_logic_testing_enabled": True}
        detector = BusinessLogicDetector(config)
        assert detector.enabled is True


class TestCryptographicDetector:
    """Test CryptographicDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"cryptographic_testing_enabled": True}
        detector = CryptographicDetector(config)
        assert detector.enabled is True


class TestSecurityHeaderDetector:
    """Test SecurityHeaderDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"security_headers_testing_enabled": True}
        detector = SecurityHeaderDetector(config)
        assert detector.enabled is True


class TestDependencyVulnDetector:
    """Test DependencyVulnDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"dependency_vuln_testing_enabled": True}
        detector = DependencyVulnDetector(config)
        assert detector.enabled is True


class TestTOCTOUDetector:
    """Test TOCTOUDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"toctou_testing_enabled": True}
        detector = TOCTOUDetector(config)
        assert detector.enabled is True


class TestInformationDisclosureDetector:
    """Test InformationDisclosureDetector."""
    
    @pytest.mark.asyncio
    async def test_initialization(self):
        config = {"information_disclosure_testing_enabled": True}
        detector = InformationDisclosureDetector(config)
        assert detector.enabled is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
