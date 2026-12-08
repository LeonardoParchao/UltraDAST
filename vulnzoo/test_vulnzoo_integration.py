"""
Basic integration tests for VulnZoo components.
"""

import pytest
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))
sys.path.insert(0, str(Path(__file__).parent))


class TestVulnZooComponents:
    """Test VulnZoo component initialization."""
    
    @pytest.mark.unit
    def test_callback_server_init(self):
        """Test callback server initialization."""
        from callback_server import CallbackServer
        server = CallbackServer()
        assert server is not None
        assert server.host == '127.0.0.1'
        assert server.port == 8888
    
    @pytest.mark.unit
    def test_recording_proxy_init(self):
        """Test recording proxy initialization."""
        from recording_proxy import RecordingProxy
        proxy = RecordingProxy()
        assert proxy is not None
        assert proxy.proxy_host == '127.0.0.1'
        assert proxy.proxy_port == 9999
    
    @pytest.mark.unit
    def test_vulnzoo_target_imports(self):
        """Test VulnZoo target imports."""
        from vulnzoo_target import app, TARGET_MODE
        assert app is not None
        # TARGET_MODE can be changed during tests, just check it's a valid mode
        assert TARGET_MODE in ['full', 'benign', 'waf', 'slow']
    
    @pytest.mark.unit
    def test_dns_simulator_init(self):
        """Test DNS simulator initialization."""
        from callback_server import DNSSimulator
        dns = DNSSimulator()
        assert dns is not None
        assert len(dns.dns_log) == 0
