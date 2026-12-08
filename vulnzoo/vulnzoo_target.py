"""
VulnZoo Target Application

A deterministic, paired, layered test target for the security scanner.
Every vulnerability has a safe counterpart for precision testing.
"""

from flask import Flask, request, Response, jsonify
import time
import threading
import hashlib
import base64
import json
from datetime import datetime


app = Flask(__name__)

# Mode: 'benign', 'waf', 'slow', or 'full'
TARGET_MODE = 'full'

# OOB callback server address
OOB_CALLBACK_HOST = '127.0.0.1'
OOB_CALLBACK_PORT = 8888

# Latency for slow mode
SLOW_MODE_LATENCY = 2.0

# WAF blocked patterns (simple WAF simulation)
WAF_BLOCKED_PATTERNS = [
    "'", '"', '<script', '../', 'sleep(', 'union ', 'etc/passwd',
    'DROP', 'xp_cmdshell', 'INTO OUTFILE', '${', '{{'
]


def is_waf_blocked(payload):
    """Check if payload is blocked by WAF mode."""
    if TARGET_MODE != 'waf':
        return False
    for pattern in WAF_BLOCKED_PATTERNS:
        if pattern.lower() in payload.lower():
            return True
    return False


def apply_slow_mode():
    """Apply latency in slow mode."""
    if TARGET_MODE == 'slow':
        time.sleep(SLOW_MODE_LATENCY)


# ============================================================================
# Database Simulation (Deterministic)
# ============================================================================

USER_DB = {
    1: {'id': 1, 'username': 'admin', 'role': 'admin'},
    2: {'id': 2, 'username': 'user', 'role': 'user'},
    3: {'id': 3, 'username': 'guest', 'role': 'guest'}
}


def execute_query(query):
    """
    Simulate SQL execution with deterministic responses.
    Returns error for SQLi, results for safe queries.
    """
    if "'" in query or '"' in query:
        # SQLi error simulation
        return f"Error: You have an error in your SQL syntax near '{query[:50]}...'"
    
    # Safe query execution
    if 'SELECT' in query.upper() and 'id' in query.lower():
        user_id = query.split('=')[-1].strip().strip("'\";")
        try:
            user_id = int(user_id)
            return json.dumps(USER_DB.get(user_id, {}))
        except:
            return "Error: Invalid user ID"
    
    return "Query executed successfully"


# ============================================================================
# Injection Endpoints
# ============================================================================

@app.route('/sqli/error', methods=['GET'])
def sqli_error():
    """SQLi error-based injection endpoint."""
    query_param = request.args.get('id', '1')
    
    if is_waf_blocked(query_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    query = f"SELECT * FROM users WHERE id = '{query_param}'"
    result = execute_query(query)
    
    return Response(result, content_type='text/plain')


@app.route('/safe/sqli/error', methods=['GET'])
def safe_sqli_error():
    """Safe SQLi endpoint (parameterized)."""
    query_param = request.args.get('id', '1')
    
    if is_waf_blocked(query_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    # Safe parameterized query simulation
    try:
        user_id = int(query_param)
        result = json.dumps(USER_DB.get(user_id, {}))
    except:
        result = "Error: Invalid user ID"
    
    return Response(result, content_type='text/plain')


@app.route('/sqli/boolean', methods=['GET'])
def sqli_boolean():
    """SQLi boolean-based injection endpoint."""
    query_param = request.args.get('id', '1')
    
    if is_waf_blocked(query_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if '1=1' in query_param or '1=2' in query_param:
        # Boolean response
        return Response("True" if '1=1' in query_param else "False", content_type='text/plain')
    
    return Response("Unknown", content_type='text/plain')


@app.route('/safe/sqli/boolean', methods=['GET'])
def safe_sqli_boolean():
    """Safe boolean endpoint."""
    query_param = request.args.get('id', '1')
    
    if is_waf_blocked(query_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    return Response("True", content_type='text/plain')


@app.route('/sqli/time', methods=['GET'])
def sqli_time():
    """SQLi time-based injection endpoint."""
    query_param = request.args.get('id', '1')
    
    if is_waf_blocked(query_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if 'sleep' in query_param.lower() or 'waitfor' in query_param.lower():
        # Time-based delay
        time.sleep(2)
        return Response("Delayed", content_type='text/plain')
    
    return Response("Normal", content_type='text/plain')


@app.route('/safe/sqli/time', methods=['GET'])
def safe_sqli_time():
    """Safe time endpoint."""
    return Response("Normal", content_type='text/plain')


@app.route('/sqli/union', methods=['GET'])
def sqli_union():
    """SQLi UNION-based injection endpoint."""
    query_param = request.args.get('id', '1')
    
    if is_waf_blocked(query_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if 'union' in query_param.lower():
        # UNION response
        return Response("admin:password123:user:admin", content_type='text/plain')
    
    return Response("user:normal:user", content_type='text/plain')


@app.route('/safe/sqli/union', methods=['GET'])
def safe_sqli_union():
    """Safe UNION endpoint."""
    return Response("user:normal:user", content_type='text/plain')


@app.route('/nosql/injection', methods=['POST'])
def nosql_injection():
    """NoSQL injection endpoint."""
    data = request.get_json() or {}
    username = data.get('username', '')
    
    if is_waf_blocked(username):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if '$ne' in username or "'\"']" in username:
        # NoSQLi response
        return Response("all_users泄露", content_type='text/plain')
    
    return Response("user_found", content_type='text/plain')


@app.route('/safe/nosql/injection', methods=['POST'])
def safe_nosql_injection():
    """Safe NoSQL endpoint."""
    return Response("user_found", content_type='text/plain')


@app.route('/ldap/injection', methods=['GET'])
def ldap_injection():
    """LDAP injection endpoint."""
    query_param = request.args.get('uid', '')
    
    if is_waf_blocked(query_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if '*' in query_param or ')' in query_param:
        # LDAPi response
        return Response("uid=admin,ou=users,dc=example,dc=com", content_type='text/plain')
    
    return Response("uid=user,ou=users,dc=example,dc=com", content_type='text/plain')


@app.route('/safe/ldap/injection', methods=['GET'])
def safe_ldap_injection():
    """Safe LDAP endpoint."""
    return Response("uid=user,ou=users,dc=example,dc=com", content_type='text/plain')


@app.route('/cmd/injection', methods=['GET'])
def cmd_injection():
    """OS command injection endpoint."""
    cmd_param = request.args.get('file', '')
    
    if is_waf_blocked(cmd_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if ';' in cmd_param or '|' in cmd_param or '`' in cmd_param or '$(' in cmd_param:
        # Command injection response
        return Response("uid=0(root) gid=0(root)", content_type='text/plain')
    
    return Response("file_content", content_type='text/plain')


@app.route('/safe/cmd/injection', methods=['GET'])
def safe_cmd_injection():
    """Safe command endpoint."""
    return Response("file_content", content_type='text/plain')


@app.route('/ssti/jinja2', methods=['POST'])
def ssti_jinja2():
    """SSTI Jinja2 injection endpoint."""
    data = request.get_json() or {}
    template = data.get('template', '')
    
    if is_waf_blocked(template):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if '{{' in template or '{%' in template:
        # SSTI response
        return Response("config_secret_key", content_type='text/plain')
    
    return Response("rendered_template", content_type='text/plain')


@app.route('/safe/ssti/jinja2', methods=['POST'])
def safe_ssti_jinja2():
    """Safe SSTI endpoint."""
    return Response("rendered_template", content_type='text/plain')


@app.route('/graphql', methods=['POST'])
def graphql_injection():
    """GraphQL injection endpoint."""
    data = request.get_json() or {}
    query = data.get('query', '')
    
    if is_waf_blocked(query):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if '__schema' in query or 'introspection' in query.lower():
        # GraphQL introspection response
        return Response('{"data":{"__schema":{"types":[{"name":"User"}]}}}', content_type='application/json')
    
    return Response('{"data":{"user":{"id":"1"}}}', content_type='application/json')


@app.route('/safe/graphql', methods=['POST'])
def safe_graphql():
    """Safe GraphQL endpoint."""
    return Response('{"data":{"user":{"id":"1"}}}', content_type='application/json')


# ============================================================================
# Client-Side Endpoints
# ============================================================================

@app.route('/xss/reflected/text', methods=['GET'])
def xss_reflected_text():
    """Reflected XSS in text context."""
    input_param = request.args.get('input', '')
    
    if is_waf_blocked(input_param):
        return Response("WAF Blocked", status=403)
    
    return Response(f"Your input: {input_param}", content_type='text/html')


@app.route('/safe/xss/reflected/text', methods=['GET'])
def safe_xss_reflected_text():
    """Safe reflected text endpoint."""
    input_param = request.args.get('input', '')
    # Escaped output
    escaped = input_param.replace('<', '&lt;').replace('>', '&gt;')
    return Response(f"Your input: {escaped}", content_type='text/html')


@app.route('/xss/reflected/attribute', methods=['GET'])
def xss_reflected_attribute():
    """Reflected XSS in attribute context."""
    input_param = request.args.get('input', '')
    
    if is_waf_blocked(input_param):
        return Response("WAF Blocked", status=403)
    
    return Response(f'<input value="{input_param}">', content_type='text/html')


@app.route('/safe/xss/reflected/attribute', methods=['GET'])
def safe_xss_reflected_attribute():
    """Safe reflected attribute endpoint."""
    input_param = request.args.get('input', '')
    escaped = input_param.replace('"', '&quot;')
    return Response(f'<input value="{escaped}">', content_type='text/html')


@app.route('/xss/reflected/script', methods=['GET'])
def xss_reflected_script():
    """Reflected XSS in script string context."""
    input_param = request.args.get('input', '')
    
    if is_waf_blocked(input_param):
        return Response("WAF Blocked", status=403)
    
    return Response(f'<script>var x = "{input_param}";</script>', content_type='text/html')


@app.route('/safe/xss/reflected/script', methods=['GET'])
def safe_xss_reflected_script():
    """Safe reflected script endpoint."""
    input_param = request.args.get('input', '')
    escaped = input_param.replace('"', '\\"')
    return Response(f'<script>var x = "{escaped}";</script>', content_type='text/html')


@app.route('/xss/dom/source', methods=['GET'])
def xss_dom_source():
    """DOM XSS with source endpoint."""
    return Response('''
        <html>
        <body>
        <div id="output"></div>
        <script>
            var hash = window.location.hash.substring(1);
            document.getElementById("output").innerHTML = hash;
        </script>
        </body>
        </html>
    ''', content_type='text/html')


@app.route('/safe/xss/dom/source', methods=['GET'])
def safe_xss_dom_source():
    """Safe DOM XSS endpoint."""
    return Response('''
        <html>
        <body>
        <div id="output"></div>
        <script>
            var hash = window.location.hash.substring(1);
            document.getElementById("output").textContent = hash;
        </script>
        </body>
        </html>
    ''', content_type='text/html')


@app.route('/csp/bypass', methods=['GET'])
def csp_bypass():
    """CSP with bypassable policy."""
    return Response('''
        <html>
        <head>
        <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'">
        </head>
        <body>
        <div id="output"></div>
        </body>
        </html>
    ''', content_type='text/html')


@app.route('/safe/csp/bypass', methods=['GET'])
def safe_csp_bypass():
    """Safe CSP endpoint."""
    return Response('''
        <html>
        <head>
        <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'">
        </head>
        <body>
        <div id="output"></div>
        </body>
        </html>
    ''', content_type='text/html')


# ============================================================================
# File/Path Endpoints
# ============================================================================

@app.route('/path/traversal', methods=['GET'])
def path_traversal():
    """Path traversal endpoint."""
    file_param = request.args.get('file', '')
    
    if is_waf_blocked(file_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if '../' in file_param or '..\\' in file_param:
        # Path traversal response
        if 'etc/passwd' in file_param:
            return Response("root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:user:/home/user:/bin/bash", content_type='text/plain')
        elif 'windows/win.ini' in file_param.lower():
            return Response("[boot loader]\ntimeout=30\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS", content_type='text/plain')
    
    return Response("file_content", content_type='text/plain')


@app.route('/safe/path/traversal', methods=['GET'])
def safe_path_traversal():
    """Safe path traversal endpoint."""
    return Response("file_content", content_type='text/plain')


@app.route('/php/wrapper', methods=['GET'])
def php_wrapper():
    """PHP wrapper endpoint."""
    file_param = request.args.get('file', '')
    
    if is_waf_blocked(file_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if 'php://' in file_param or 'data://' in file_param:
        # PHP wrapper response
        return Response("sensitive_data", content_type='text/plain')
    
    return Response("file_content", content_type='text/plain')


@app.route('/safe/php/wrapper', methods=['GET'])
def safe_php_wrapper():
    """Safe PHP wrapper endpoint."""
    return Response("file_content", content_type='text/plain')


@app.route('/file/upload', methods=['POST'])
def file_upload():
    """File upload endpoint accepting webshell."""
    if 'file' not in request.files:
        return Response("No file uploaded", status=400)
    
    file = request.files['file']
    filename = file.filename
    
    if is_waf_blocked(filename):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if filename.endswith('.php') or filename.endswith('.jsp') or filename.endswith('.asp'):
        # Webshell acceptance
        return Response(f"File uploaded: {filename}", content_type='text/plain')
    
    return Response(f"File uploaded: {filename}", content_type='text/plain')


@app.route('/safe/file/upload', methods=['POST'])
def safe_file_upload():
    """Safe file upload endpoint."""
    if 'file' not in request.files:
        return Response("No file uploaded", status=400)
    
    file = request.files['file']
    filename = file.filename
    
    # Only allow safe extensions
    allowed = ['.txt', '.jpg', '.png', '.pdf']
    if not any(filename.endswith(ext) for ext in allowed):
        return Response("Invalid file type", status=400)
    
    return Response(f"File uploaded: {filename}", content_type='text/plain')


# ============================================================================
# Request-Level Endpoints
# ============================================================================

@app.route('/crlf/injection', methods=['GET'])
def crlf_injection():
    """CRLF injection endpoint."""
    redirect_param = request.args.get('redirect', '/')
    
    if is_waf_blocked(redirect_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if '\r\n' in redirect_param or '\n' in redirect_param:
        # CRLF response
        response = Response("Redirecting...")
        response.headers['X-Custom-Header'] = 'injected'
        return response
    
    return Response("Redirecting...", status=302)


@app.route('/safe/crlf/injection', methods=['GET'])
def safe_crlf_injection():
    """Safe CRLF endpoint."""
    redirect_param = request.args.get('redirect', '/')
    return Response("Redirecting...", status=302)


@app.route('/header/injection', methods=['GET'])
def header_injection():
    """Header injection endpoint."""
    host_header = request.headers.get('Host', '')
    
    if is_waf_blocked(host_header):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if 'evil.com' in host_header:
        # Host header injection
        return Response(f"Host: {host_header}", content_type='text/plain')
    
    return Response("Normal response", content_type='text/plain')


@app.route('/safe/header/injection', methods=['GET'])
def safe_header_injection():
    """Safe header injection endpoint."""
    return Response("Normal response", content_type='text/plain')


@app.route('/cache/poison', methods=['GET'])
def cache_poison():
    """Cache poisoning endpoint."""
    cache_key = request.headers.get('X-Cache-Key', 'default')
    
    if is_waf_blocked(cache_key):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if cache_key == 'poison':
        # Cache poisoned response
        return Response("Malicious Content", content_type='text/html')
    
    return Response("Normal Content", content_type='text/html')


@app.route('/safe/cache/poison', methods=['GET'])
def safe_cache_poison():
    """Safe cache poisoning endpoint."""
    return Response("Normal Content", content_type='text/html')


# ============================================================================
# Server-Side Endpoints
# ============================================================================

@app.route('/ssrf/metadata', methods=['GET'])
def ssrf_metadata():
    """SSRF to metadata endpoint."""
    url_param = request.args.get('url', '')
    
    if is_waf_blocked(url_param):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if '169.254.169.254' in url_param or 'metadata' in url_param.lower():
        # AWS metadata response
        return Response('{"instance-id":"i-1234567890abcdef0","local-ipv4":"172.31.32.123"}', content_type='application/json')
    elif 'metadata.google.internal' in url_param:
        # GCP metadata response
        return Response('{"instance":{"id":"1234567890","name":"test-instance"}}', content_type='application/json')
    elif '169.254.169.254' in url_param:
        # Azure metadata response
        return Response('{"compute":{"location":"eastus","name":"vm-name"}}', content_type='application/json')
    
    return Response("URL fetched successfully", content_type='text/plain')


@app.route('/safe/ssrf/metadata', methods=['GET'])
def safe_ssrf_metadata():
    """Safe SSRF endpoint."""
    return Response("URL fetched successfully", content_type='text/plain')


@app.route('/xxe/file', methods=['POST'])
def xxe_file():
    """XXE file reading endpoint."""
    data = request.data.decode('utf-8', errors='ignore')
    
    if is_waf_blocked(data):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if '<!ENTITY' in data and 'SYSTEM' in data:
        # XXE response
        return Response("secret_file_content", content_type='text/plain')
    
    return Response("XML processed", content_type='text/plain')


@app.route('/safe/xxe/file', methods=['POST'])
def safe_xxe_file():
    """Safe XXE endpoint."""
    return Response("XML processed", content_type='text/plain')


@app.route('/deserialization', methods=['POST'])
def deserialization():
    """Deserialization endpoint."""
    data = request.data
    
    if is_waf_blocked(data.decode('utf-8', errors='ignore')):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if b'__reduce__' in data or b'pickle' in data.lower():
        # Deserialization response
        return Response("RCE: command executed", content_type='text/plain')
    
    return Response("Object deserialized", content_type='text/plain')


@app.route('/safe/deserialization', methods=['POST'])
def safe_deserialization():
    """Safe deserialization endpoint."""
    return Response("Object deserialized", content_type='text/plain')


# ============================================================================
# Stateful Endpoints
# ============================================================================

# In-memory storage for stateful tests
STORED_DATA = {}


@app.route('/stored/xss/submit', methods=['POST'])
def stored_xss_submit():
    """Stored XSS submission endpoint."""
    data = request.get_json() or {}
    content = data.get('content', '')
    
    if is_waf_blocked(content):
        return Response("WAF Blocked", status=403)
    
    # Store content
    STORED_DATA['xss_content'] = content
    return Response("Content stored", content_type='text/plain')


@app.route('/stored/xss/view', methods=['GET'])
def stored_xss_view():
    """Stored XSS view endpoint."""
    content = STORED_DATA.get('xss_content', '')
    return Response(f"<div>{content}</div>", content_type='text/html')


@app.route('/safe/stored/xss/submit', methods=['POST'])
def safe_stored_xss_submit():
    """Safe stored XSS submission."""
    data = request.get_json() or {}
    content = data.get('content', '')
    # Escape content
    escaped = content.replace('<', '&lt;').replace('>', '&gt;')
    STORED_DATA['safe_xss_content'] = escaped
    return Response("Content stored", content_type='text/plain')


@app.route('/safe/stored/xss/view', methods=['GET'])
def safe_stored_xss_view():
    """Safe stored XSS view."""
    content = STORED_DATA.get('safe_xss_content', '')
    return Response(f"<div>{content}</div>", content_type='text/html')


@app.route('/secondorder/sqli/submit', methods=['POST'])
def secondorder_sqli_submit():
    """Second-order SQLi submission endpoint."""
    data = request.get_json() or {}
    username = data.get('username', '')
    
    if is_waf_blocked(username):
        return Response("WAF Blocked", status=403)
    
    # Store username
    STORED_DATA['username'] = username
    return Response("User created", content_type='text/plain')


@app.route('/secondorder/sqli/view', methods=['GET'])
def secondorder_sqli_view():
    """Second-order SQLi view endpoint."""
    username = STORED_DATA.get('username', '')
    
    # Simulate SQLi in view
    if "'" in username or '"' in username:
        return Response(f"Error: You have an error in your SQL syntax near '{username}'", content_type='text/plain')
    
    return Response(f"User: {username}", content_type='text/plain')


@app.route('/safe/secondorder/sqli/submit', methods=['POST'])
def safe_secondorder_sqli_submit():
    """Safe second-order SQLi submission."""
    data = request.get_json() or {}
    username = data.get('username', '')
    STORED_DATA['safe_username'] = username
    return Response("User created", content_type='text/plain')


@app.route('/safe/secondorder/sqli/view', methods=['GET'])
def safe_secondorder_sqli_view():
    """Safe second-order SQLi view."""
    username = STORED_DATA.get('safe_username', '')
    return Response(f"User: {username}", content_type='text/plain')


# ============================================================================
# Concurrency Endpoints
# ============================================================================

# Race condition state
COUPON_REDEEMED = False
COUPON_LOCK = threading.Lock()


@app.route('/race/coupon', methods=['POST'])
def race_coupon():
    """Race condition coupon redemption endpoint."""
    global COUPON_REDEEMED
    
    with COUPON_LOCK:
        if not COUPON_REDEEMED:
            # Simulate delay
            time.sleep(0.01)
            COUPON_REDEEMED = True
            return Response("Coupon redeemed", content_type='text/plain')
        else:
            return Response("Coupon already redeemed", content_type='text/plain')


@app.route('/safe/race/coupon', methods=['POST'])
def safe_race_coupon():
    """Safe coupon endpoint (idempotent)."""
    return Response("Coupon redeemed", content_type='text/plain')


@app.route('/race/reset', methods=['POST'])
def race_reset():
    """Reset race condition state."""
    global COUPON_REDEEMED
    COUPON_REDEEMED = False
    return Response("Race state reset", content_type='text/plain')


# ============================================================================
# Protocol Endpoints
# ============================================================================

@app.route('/websocket/echo', methods=['GET'])
def websocket_echo():
    """WebSocket echo endpoint info."""
    return Response("WebSocket endpoint available at ws://127.0.0.1:5000/ws/echo", content_type='text/plain')


@app.route('/grpc/service', methods=['POST'])
def grpc_service():
    """gRPC service endpoint info."""
    return Response("gRPC service available at 127.0.0.1:50051", content_type='text/plain')


@app.route('/http2/supported', methods=['GET'])
def http2_supported():
    """HTTP/2 support endpoint."""
    return Response("HTTP/2 supported", content_type='text/plain')


# ============================================================================
# Auth Endpoints
# ============================================================================

JWT_SECRET = "weak_secret_key"
WEAK_HMAC_SECRETS = ["secret", "password", "123456", "admin"]


@app.route('/jwt/none', methods=['POST'])
def jwt_none():
    """JWT accepting alg: none."""
    token = request.get_json() or {}
    jwt_token = token.get('token', '')
    
    if is_waf_blocked(jwt_token):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if 'alg:none' in jwt_token or 'alg": "none' in jwt_token:
        # JWT alg: none bypass
        return Response('{"user":"admin","role":"admin"}', content_type='application/json')
    
    return Response('{"user":"guest","role":"guest"}', content_type='application/json')


@app.route('/safe/jwt/none', methods=['POST'])
def safe_jwt_none():
    """Safe JWT endpoint."""
    return Response('{"user":"guest","role":"guest"}', content_type='application/json')


@app.route('/jwt/weak_secret', methods=['POST'])
def jwt_weak_secret():
    """JWT with weak HMAC secret."""
    token = request.get_json() or {}
    jwt_token = token.get('token', '')
    
    if is_waf_blocked(jwt_token):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    # Check against weak secrets
    for secret in WEAK_HMAC_SECRETS:
        if secret in jwt_token.lower():
            return Response('{"user":"admin","role":"admin"}', content_type='application/json')
    
    return Response('{"user":"guest","role":"guest"}', content_type='application/json')


@app.route('/safe/jwt/weak_secret', methods=['POST'])
def safe_jwt_weak_secret():
    """Safe JWT weak secret endpoint."""
    return Response('{"user":"guest","role":"guest"}', content_type='application/json')


@app.route('/jwt/algorithm_confusion', methods=['POST'])
def jwt_algorithm_confusion():
    """JWT algorithm confusion endpoint."""
    token = request.get_json() or {}
    jwt_token = token.get('token', '')
    
    if is_waf_blocked(jwt_token):
        return Response("WAF Blocked", status=403)
    
    apply_slow_mode()
    
    if 'RS256' in jwt_token and 'HS256' in jwt_token:
        # Algorithm confusion
        return Response('{"user":"admin","role":"admin"}', content_type='application/json')
    
    return Response('{"user":"guest","role":"guest"}', content_type='application/json')


@app.route('/safe/jwt/algorithm_confusion', methods=['POST'])
def safe_jwt_algorithm_confusion():
    """Safe JWT algorithm confusion endpoint."""
    return Response('{"user":"guest","role":"guest"}', content_type='application/json')


# ============================================================================
# Manifest Endpoint
# ============================================================================

@app.route('/manifest', methods=['GET'])
def manifest():
    """Endpoint manifest listing all vulnerabilities."""
    manifest_data = {
        "vulnerable_endpoints": {
            "injection": [
                "/sqli/error",
                "/sqli/boolean",
                "/sqli/time",
                "/sqli/union",
                "/nosql/injection",
                "/ldap/injection",
                "/cmd/injection",
                "/ssti/jinja2",
                "/graphql"
            ],
            "client_side": [
                "/xss/reflected/text",
                "/xss/reflected/attribute",
                "/xss/reflected/script",
                "/xss/dom/source",
                "/csp/bypass"
            ],
            "file_path": [
                "/path/traversal",
                "/php/wrapper",
                "/file/upload"
            ],
            "request_level": [
                "/crlf/injection",
                "/header/injection",
                "/cache/poison"
            ],
            "server_side": [
                "/ssrf/metadata",
                "/xxe/file",
                "/deserialization"
            ],
            "stateful": [
                "/stored/xss/submit",
                "/secondorder/sqli/submit"
            ],
            "concurrency": [
                "/race/coupon"
            ],
            "auth": [
                "/jwt/none",
                "/jwt/weak_secret",
                "/jwt/algorithm_confusion"
            ]
        },
        "safe_endpoints": {
            "injection": [
                "/safe/sqli/error",
                "/safe/sqli/boolean",
                "/safe/sqli/time",
                "/safe/sqli/union",
                "/safe/nosql/injection",
                "/safe/ldap/injection",
                "/safe/cmd/injection",
                "/safe/ssti/jinja2",
                "/safe/graphql"
            ],
            "client_side": [
                "/safe/xss/reflected/text",
                "/safe/xss/reflected/attribute",
                "/safe/xss/reflected/script",
                "/safe/xss/dom/source",
                "/safe/csp/bypass"
            ],
            "file_path": [
                "/safe/path/traversal",
                "/safe/php/wrapper",
                "/safe/file/upload"
            ],
            "request_level": [
                "/safe/crlf/injection",
                "/safe/header/injection",
                "/safe/cache/poison"
            ],
            "server_side": [
                "/safe/ssrf/metadata",
                "/safe/xxe/file",
                "/safe/deserialization"
            ],
            "stateful": [
                "/safe/stored/xss/submit",
                "/safe/secondorder/sqli/submit"
            ],
            "concurrency": [
                "/safe/race/coupon"
            ],
            "auth": [
                "/safe/jwt/none",
                "/safe/jwt/weak_secret",
                "/safe/jwt/algorithm_confusion"
            ]
        },
        "mode": TARGET_MODE,
        "oob_callback": f"{OOB_CALLBACK_HOST}:{OOB_CALLBACK_PORT}"
    }
    
    return Response(json.dumps(manifest_data, indent=2), content_type='application/json')


@app.route('/mode', methods=['POST'])
def set_mode():
    """Set target mode (benign, waf, slow, full)."""
    global TARGET_MODE
    data = request.get_json() or {}
    mode = data.get('mode', 'full')
    
    if mode in ['benign', 'waf', 'slow', 'full']:
        TARGET_MODE = mode
        return Response(f"Mode set to: {mode}", content_type='text/plain')
    
    return Response("Invalid mode", status=400)


@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint."""
    return Response("OK", content_type='text/plain')


if __name__ == '__main__':
    # Find available port
    import socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(('', 0))
    port = sock.getsockname()[1]
    sock.close()
    
    print(f"VulnZoo target running on port {port}")
    print(f"Mode: {TARGET_MODE}")
    print(f"Manifest available at: http://127.0.0.1:{port}/manifest")
    
    app.run(host='127.0.0.1', port=port, debug=False, threaded=True)
