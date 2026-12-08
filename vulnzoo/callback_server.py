"""
OOB Callback Server for VulnZoo

Records HTTP and DNS callbacks for blind injection testing.
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import json
import threading
import time
from datetime import datetime
from collections import defaultdict


class CallbackHandler(BaseHTTPRequestHandler):
    """HTTP callback handler for OOB data exfiltration."""
    
    # Shared callback log
    callback_log = defaultdict(list)
    log_lock = threading.Lock()
    
    def log_message(self, format, *args):
        """Suppress default logging."""
        pass
    
    def do_GET(self):
        """Handle GET callback requests."""
        self._handle_callback('GET')
    
    def do_POST(self):
        """Handle POST callback requests."""
        self._handle_callback('POST')
    
    def _handle_callback(self, method):
        """Process callback and log details."""
        # Extract correlation ID from path or query
        path = self.path
        correlation_id = None
        data = None
        
        # Try to extract correlation ID from path
        parts = path.strip('/').split('/')
        if len(parts) > 0:
            correlation_id = parts[0]
        
        # Read POST data if present
        if method == 'POST':
            content_length = int(self.headers.get('Content-Length', 0))
            if content_length > 0:
                data = self.rfile.read(content_length).decode('utf-8', errors='ignore')
        
        # Extract headers
        headers = dict(self.headers)
        
        # Log the callback
        callback_entry = {
            'timestamp': datetime.utcnow().isoformat(),
            'method': method,
            'path': path,
            'correlation_id': correlation_id,
            'headers': headers,
            'data': data,
            'client_address': self.client_address[0]
        }
        
        with CallbackHandler.log_lock:
            CallbackHandler.callback_log['http'].append(callback_entry)
        
        # Send response
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'Callback received')
    
    @classmethod
    def get_log(cls):
        """Get the callback log."""
        with cls.log_lock:
            return dict(cls.callback_log)
    
    @classmethod
    def clear_log(cls):
        """Clear the callback log."""
        with cls.log_lock:
            cls.callback_log.clear()


class CallbackServer:
    """HTTP callback server for OOB testing."""
    
    def __init__(self, host='127.0.0.1', port=8888):
        self.host = host
        self.port = port
        self.server = None
        self.server_thread = None
        self.running = False
    
    def start(self):
        """Start the callback server."""
        self.server = HTTPServer((self.host, self.port), CallbackHandler)
        self.running = True
        
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        
        # Wait for server to start
        time.sleep(0.1)
        
        return f"http://{self.host}:{self.port}"
    
    def stop(self):
        """Stop the callback server."""
        if self.server:
            self.running = False
            self.server.shutdown()
            self.server.server_close()
            if self.server_thread:
                self.server_thread.join(timeout=2)
    
    def get_callbacks(self):
        """Get all recorded callbacks."""
        return CallbackHandler.get_log()
    
    def clear_callbacks(self):
        """Clear callback log."""
        CallbackHandler.clear_log()


class DNSSimulator:
    """DNS callback simulator (logs DNS queries)."""
    
    def __init__(self):
        self.dns_log = []
        self.log_lock = threading.Lock()
    
    def log_query(self, query_type, query_name, client_ip):
        """Log a DNS query."""
        entry = {
            'timestamp': datetime.utcnow().isoformat(),
            'query_type': query_type,
            'query_name': query_name,
            'client_ip': client_ip
        }
        
        with self.log_lock:
            self.dns_log.append(entry)
    
    def get_log(self):
        """Get DNS query log."""
        with self.log_lock:
            return list(self.dns_log)
    
    def clear_log(self):
        """Clear DNS log."""
        with self.log_lock:
            self.dns_log.clear()


if __name__ == '__main__':
    # Run callback server standalone
    server = CallbackServer()
    print(f"Starting callback server on {server.host}:{server.port}")
    url = server.start()
    print(f"Callback server running at: {url}")
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down callback server...")
        server.stop()
