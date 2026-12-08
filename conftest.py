"""
Pytest configuration and fixtures for random_scanner test suite.
"""

import pytest
import asyncio
import json
import tempfile
import os
from pathlib import Path
from datetime import datetime
from typing import Dict, Any
import warnings

# Add parent directory to path for imports
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))


def pytest_configure(config):
    """Configure pytest to suppress requests dependency warning."""
    warnings.filterwarnings("ignore", message=".*urllib3.*doesn't match a supported version.*")


@pytest.fixture(scope="session")
def event_loop():
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def temp_config_file():
    """Create a temporary configuration file for testing."""
    config = {
        "target_url": "http://test.local",
        "maturity_level": 1,
        "max_concurrent_requests": 10,
        "request_timeout": 30,
        "enable_control_payloads": True,
        "control_payload_threshold": 0.1,
        "enable_advanced_oob": False,
        "authentication_test_suite_enabled": False,
        "dual_session_idor_enabled": False,
        "request_cache": {
            "enabled": True,
            "max_size": 100,
            "default_ttl": 300
        },
        "vulnerability_storage": {
            "db_path": ":memory:",
            "cleanup_old_vulnerabilities": False
        }
    }
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump(config, f)
        temp_path = f.name
    
    yield temp_path
    
    # Cleanup
    try:
        os.unlink(temp_path)
    except:
        pass


@pytest.fixture
def sample_response_dict():
    """Create a sample HTTP response as a dictionary."""
    return {
        "status": 200,
        "headers": {'Content-Type': 'text/html'},
        "cookies": {},
        "content": '<html><body>Test content</body></html>',
        "text": '<html><body>Test content</body></html>',
        "url": 'http://test.local/page',
        "elapsed": 0.5
    }


@pytest.fixture
def sample_json_response_dict():
    """Create a sample JSON response as a dictionary."""
    return {
        "status": 200,
        "headers": {'Content-Type': 'application/json'},
        "cookies": {},
        "content": '{"key": "value"}',
        "text": '{"key": "value"}',
        "url": 'http://test.local/api',
        "elapsed": 0.3
    }


@pytest.fixture
def sample_vulnerability():
    """Create a sample vulnerability finding."""
    return {
        "id": "vuln-001",
        "severity": "high",
        "category": "SQL Injection",
        "url": "http://test.local/api/users?id=1",
        "payload": "' OR 1=1--",
        "evidence": "MySQL syntax error in response",
        "cwe": "CWE-89",
        "confidence": 0.85,
        "timestamp": datetime.utcnow().isoformat()
    }


@pytest.fixture
def synthetic_test_cases():
    """Synthetic test cases for FP/FN calculation."""
    return {
        "sql_injection": {
            "vulnerable_responses": [
                {
                    "payload": "' OR 1=1--",
                    "response_body": "You have an error in your SQL syntax",
                    "is_vulnerable": True,
                    "expected_detection": True
                },
                {
                    "payload": "' AND 1=1--",
                    "response_body": "Query executed successfully",
                    "is_vulnerable": True,
                    "expected_detection": True
                }
            ],
            "safe_responses": [
                {
                    "payload": "' OR 1=1--",
                    "response_body": "Invalid input parameter",
                    "is_vulnerable": False,
                    "expected_detection": False
                },
                {
                    "payload": "normal text",
                    "response_body": "Page loaded successfully",
                    "is_vulnerable": False,
                    "expected_detection": False
                }
            ]
        },
        "xss": {
            "vulnerable_responses": [
                {
                    "payload": "<script>alert(1)</script>",
                    "response_body": "<script>alert(1)</script>",
                    "is_vulnerable": True,
                    "expected_detection": True
                },
                {
                    "payload": "<img src=x onerror=alert(1)>",
                    "response_body": "<img src=x onerror=alert(1)>",
                    "is_vulnerable": True,
                    "expected_detection": True
                }
            ],
            "safe_responses": [
                {
                    "payload": "<script>alert(1)</script>",
                    "response_body": "&lt;script&gt;alert(1)&lt;/script&gt;",
                    "is_vulnerable": False,
                    "expected_detection": False
                }
            ]
        },
        "path_traversal": {
            "vulnerable_responses": [
                {
                    "payload": "../../../etc/passwd",
                    "response_body": "root:x:0:0:root:/root:/bin/bash",
                    "is_vulnerable": True,
                    "expected_detection": True
                }
            ],
            "safe_responses": [
                {
                    "payload": "../../../etc/passwd",
                    "response_body": "File not found",
                    "is_vulnerable": False,
                    "expected_detection": False
                }
            ]
        }
    }


@pytest.fixture
def fp_fn_tracker():
    """Track false positives and false negatives during test execution."""
    tracker = {
        "true_positives": [],
        "false_positives": [],
        "true_negatives": [],
        "false_negatives": [],
        "total_tests": 0
    }

    def record_result(test_case_id, expected_vulnerable, detected_vulnerable, details=None):
        """Record a single test result."""
        tracker["total_tests"] += 1

        if expected_vulnerable and detected_vulnerable:
            tracker["true_positives"].append({"id": test_case_id, "details": details})
        elif not expected_vulnerable and detected_vulnerable:
            tracker["false_positives"].append({"id": test_case_id, "details": details})
        elif not expected_vulnerable and not detected_vulnerable:
            tracker["true_negatives"].append({"id": test_case_id, "details": details})
        elif expected_vulnerable and not detected_vulnerable:
            tracker["false_negatives"].append({"id": test_case_id, "details": details})

    tracker["record_result"] = record_result

    def calculate_metrics():
        """Calculate FP/FN metrics."""
        total = tracker["total_tests"]
        if total == 0:
            return {"total": 0, "accuracy": 0, "precision": 0, "recall": 0, "f1": 0}

        tp = len(tracker["true_positives"])
        fp = len(tracker["false_positives"])
        tn = len(tracker["true_negatives"])
        fn = len(tracker["false_negatives"])

        accuracy = (tp + tn) / total if total > 0 else 0
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0

        return {
            "total": total,
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "false_positive_rate": fp / (fp + tn) if (fp + tn) > 0 else 0,
            "false_negative_rate": fn / (fn + tp) if (fn + tp) > 0 else 0
        }

    tracker["calculate_metrics"] = calculate_metrics

    def reset():
        """Reset tracker state."""
        tracker["true_positives"] = []
        tracker["false_positives"] = []
        tracker["true_negatives"] = []
        tracker["false_negatives"] = []
        tracker["total_tests"] = 0

    tracker["reset"] = reset

    return tracker


@pytest.fixture
def sample_cookies():
    """Sample cookies for testing."""
    return {
        "sessionid": "abc123def456",
        "csrftoken": "xyz789",
        "user_pref": "dark_mode"
    }


@pytest.fixture
def sample_headers():
    """Sample HTTP headers for testing."""
    return {
        "Content-Type": "application/json",
        "Server": "nginx/1.18.0",
        "X-Frame-Options": "DENY",
        "Set-Cookie": "sessionid=abc123; Path=/; HttpOnly"
    }
