"""
Recording Proxy for VulnZoo

Logs all HTTP requests and responses between scanner and target.
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.request
import urllib.error
import threading
import time
import json
from datetime import datetime
from collections import defaultdict


class ProxyHandler(BaseHTTPRequestHandler):
    """HTTP proxy handler that logs all traffic."""
    
    # Shared traffic log
    traffic_log = []
    log_lock = threading.Lock()
    
    # Target server
    target_host = None
    target_port = None
    
    def log_message(self, format, *args):
        """Suppress default logging."""
        pass
    
    def _get_target_url(self):
        """Construct target URL from request."""
        path = self.path
        if path.startswith('/'):
            path = path[1:]
        return f"http://{self.target_host}:{self.target_port}/{path}"
    
    def _read_request_body(self):
        """Read request body if present."""
        content_length = int(self.headers.get('Content-Length', 0))
        if content_length > 0:
            return self.rfile.read(content_length)
        return b''
    
    def _copy_headers(self, source_headers):
        """Copy headers from source to dict."""
        headers = {}
        for key, value in source_headers.items():
            headers[key] = value
        return headers
    
    def do_GET(self):
        """Handle GET requests."""
        self._handle_request('GET')
    
    def do_POST(self):
        """Handle POST requests."""
        self._handle_request('POST')
    
    def do_PUT(self):
        """Handle PUT requests."""
        self._handle_request('PUT')
    
    def do_DELETE(self):
        """Handle DELETE requests."""
        self._handle_request('DELETE')
    
    def do_HEAD(self):
        """Handle HEAD requests."""
        self._handle_request('HEAD')
    
    def do_OPTIONS(self):
        """Handle OPTIONS requests."""
        self._handle_request('OPTIONS')
    
    def do_PATCH(self):
        """Handle PATCH requests."""
        self._handle_request('PATCH')
    
    def _handle_request(self, method):
        """Forward request to target and log traffic."""
        start_time = time.time()
        
        # Read request body
        request_body = self._read_request_body()
        request_headers = self._copy_headers(self.headers)
        
        # Construct target URL
        target_url = self._get_target_url()
        
        # Prepare request
        req = urllib.request.Request(target_url, data=request_body, method=method)
        
        # Copy headers
        for key, value in request_headers.items():
            if key.lower() not in ['host', 'content-length']:
                req.add_header(key, value)
        
        response_body = b''
        response_status = 500
        response_headers = {}
        
        try:
            # Forward request to target
            with urllib.request.urlopen(req, timeout=30) as response:
                response_status = response.status
                response_headers = dict(response.headers)
                response_body = response.read()
        except urllib.error.HTTPError as e:
            response_status = e.code
            response_headers = dict(e.headers) if e.headers else {}
            response_body = e.read() if e.fp else b''
        except urllib.error.URLError as e:
            response_status = 502
            response_body = str(e.reason).encode('utf-8')
        except Exception as e:
            response_status = 500
            response_body = str(e).encode('utf-8')
        
        end_time = time.time()
        duration = end_time - start_time
        
        # Log the traffic
        traffic_entry = {
            'timestamp': datetime.utcnow().isoformat(),
            'method': method,
            'path': self.path,
            'request_headers': request_headers,
            'request_body': request_body.decode('utf-8', errors='ignore') if request_body else '',
            'response_status': response_status,
            'response_headers': response_headers,
            'response_body': response_body.decode('utf-8', errors='ignore') if response_body else '',
            'duration': duration,
            'client_address': self.client_address[0]
        }
        
        with ProxyHandler.log_lock:
            ProxyHandler.traffic_log.append(traffic_entry)
        
        # Send response to client
        self.send_response(response_status)
        for key, value in response_headers.items():
            if key.lower() not in ['connection', 'transfer-encoding']:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(response_body)
    
    @classmethod
    def get_traffic_log(cls):
        """Get the traffic log."""
        with cls.log_lock:
            return list(cls.traffic_log)
    
    @classmethod
    def clear_log(cls):
        """Clear the traffic log."""
        with cls.log_lock:
            cls.traffic_log.clear()
    
    @classmethod
    def set_target(cls, host, port):
        """Set the target server."""
        cls.target_host = host
        cls.target_port = port


class RecordingProxy:
    """Recording proxy for HTTP traffic."""
    
    def __init__(self, proxy_host='127.0.0.1', proxy_port=9999):
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.server = None
        self.server_thread = None
        self.running = False
    
    def start(self, target_host, target_port):
        """Start the recording proxy."""
        ProxyHandler.set_target(target_host, target_port)
        
        self.server = HTTPServer((self.proxy_host, self.proxy_port), ProxyHandler)
        self.running = True
        
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        
        # Wait for server to start
        time.sleep(0.1)
        
        return f"http://{self.proxy_host}:{self.proxy_port}"
    
    def stop(self):
        """Stop the recording proxy."""
        if self.server:
            self.running = False
            self.server.shutdown()
            self.server.server_close()
            if self.server_thread:
                self.server_thread.join(timeout=2)
    
    def get_traffic(self):
        """Get all recorded traffic."""
        return ProxyHandler.get_traffic_log()
    
    def clear_traffic(self):
        """Clear traffic log."""
        ProxyHandler.clear_log()
    
    def get_statistics(self):
        """Get traffic statistics."""
        traffic = self.get_traffic()
        
        total_requests = len(traffic)
        unique_requests = len(set(t['path'] for t in traffic))
        
        methods = defaultdict(int)
        status_codes = defaultdict(int)
        
        for t in traffic:
            methods[t['method']] += 1
            status_codes[t['response_status']] += 1
        
        return {
            'total_requests': total_requests,
            'unique_requests': unique_requests,
            'deduplication_rate': 1 - (unique_requests / total_requests) if total_requests > 0 else 0,
            'methods': dict(methods),
            'status_codes': dict(status_codes)
        }


if __name__ == '__main__':
    # Run proxy standalone
    proxy = RecordingProxy()
    print(f"Starting recording proxy on {proxy.proxy_host}:{proxy.proxy_port}")
    
    # Target must be specified
    import sys
    if len(sys.argv) < 3:
        print("Usage: python recording_proxy.py <target_host> <target_port>")
        sys.exit(1)
    
    target_host = sys.argv[1]
    target_port = int(sys.argv[2])
    
    url = proxy.start(target_host, target_port)
    print(f"Recording proxy running at: {url}")
    print(f"Forwarding to: {target_host}:{target_port}")
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down recording proxy...")
        proxy.stop()
