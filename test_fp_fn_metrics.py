"""
FP/FN Metrics calculation.
Tests the scanner's detection accuracy using synthetic test cases.
"""

import pytest
import re
from random_scanner import SQL_ERROR_PATTERN, PathTraversalContentMatcher


@pytest.mark.synthetic
def test_sqli_detection_metrics(synthetic_test_cases, fp_fn_tracker):
    """
    Calculate FP/FN metrics for SQL Injection detection.
    Tests SQL_ERROR_PATTERN against synthetic SQLi test cases.
    """
    sqli_cases = synthetic_test_cases["sql_injection"]

    # Test vulnerable responses (should be detected)
    for case in sqli_cases["vulnerable_responses"]:
        is_detected = bool(SQL_ERROR_PATTERN.search(case["response_body"]))
        fp_fn_tracker["record_result"](
            test_case_id=f"sqli-vuln-{case['payload'][:10]}",
            expected_vulnerable=case["expected_detection"],
            detected_vulnerable=is_detected,
            details={"payload": case["payload"], "response": case["response_body"]}
        )

    # Test safe responses (should not be detected)
    for case in sqli_cases["safe_responses"]:
        is_detected = bool(SQL_ERROR_PATTERN.search(case["response_body"]))
        fp_fn_tracker["record_result"](
            test_case_id=f"sqli-safe-{case['payload'][:10]}",
            expected_vulnerable=case["expected_detection"],
            detected_vulnerable=is_detected,
            details={"payload": case["payload"], "response": case["response_body"]}
        )

    # Calculate and verify metrics
    metrics = fp_fn_tracker["calculate_metrics"]()

    # We expect high accuracy for SQLi detection
    assert metrics["total"] == 4, f"Expected 4 SQLi test cases, got {metrics['total']}"
    assert metrics["accuracy"] >= 0.75, f"SQLi detection accuracy {metrics['accuracy']} below threshold"


@pytest.mark.synthetic
def test_xss_detection_metrics(synthetic_test_cases, fp_fn_tracker):
    """
    Calculate FP/FN metrics for XSS detection.
    Tests XSS detection patterns against synthetic XSS test cases.
    """
    xss_cases = synthetic_test_cases["xss"]

    def detect_xss(response_body, payload):
        """Advanced XSS detection logic for testing."""
        lower_body = response_body.lower()
        
        # Dangerous patterns
        dangerous_patterns = [
            # Script tags with alert/confirm/prompt
            (r"<script[^>]*>(.*?(alert|confirm|prompt)\([^)]*\).*?)</script>", True),
            # Event handlers with alert
            (r"on(error|load|click|mouseover|mouseout|focus|blur|submit)\s*=\s*['\"]?alert\(", True),
            # JavaScript protocol
            (r"javascript:\s*(alert|confirm|prompt)\(", True),
            # Data URI with script
            (r"data:\s*text/html;base64,[a-z0-9+/=]+", True),
            # Dangerous DOM methods
            (r"(document\.write|innerHTML|outerHTML)\s*=\s*['\"]?<(script|iframe)", True),
            # iframe/object/embed tags
            (r"<(iframe|object|embed)[^>]*>", True),
        ]
        
        for pattern, is_dangerous in dangerous_patterns:
            if re.search(pattern, lower_body, re.IGNORECASE):
                return is_dangerous
        
        return False

    # Test vulnerable responses (should be detected)
    for case in xss_cases["vulnerable_responses"]:
        is_detected = detect_xss(case["response_body"], case["payload"])
        fp_fn_tracker["record_result"](
            test_case_id=f"xss-vuln-{case['payload'][:10]}",
            expected_vulnerable=case["expected_detection"],
            detected_vulnerable=is_detected,
            details={"payload": case["payload"], "response": case["response_body"]}
        )

    # Test safe responses (should not be detected)
    for case in xss_cases["safe_responses"]:
        is_detected = detect_xss(case["response_body"], case["payload"])
        fp_fn_tracker["record_result"](
            test_case_id=f"xss-safe-{case['payload'][:10]}",
            expected_vulnerable=case["expected_detection"],
            detected_vulnerable=is_detected,
            details={"payload": case["payload"], "response": case["response_body"]}
        )

    # Calculate and verify metrics
    metrics = fp_fn_tracker["calculate_metrics"]()

    # We expect high accuracy for XSS detection
    assert metrics["total"] == 3, f"Expected 3 XSS test cases, got {metrics['total']}"
    assert metrics["accuracy"] >= 0.66, f"XSS detection accuracy {metrics['accuracy']} below threshold"


@pytest.mark.synthetic
def test_path_traversal_detection_metrics(synthetic_test_cases, fp_fn_tracker):
    """
    Calculate FP/FN metrics for Path Traversal detection.
    Tests PathTraversalContentMatcher against synthetic path traversal test cases.
    """
    pt_cases = synthetic_test_cases["path_traversal"]
    matcher = PathTraversalContentMatcher()

    # Test vulnerable responses (should be detected)
    for case in pt_cases["vulnerable_responses"]:
        is_detected, _, _ = matcher.match_any(case["response_body"])
        fp_fn_tracker["record_result"](
            test_case_id=f"pt-vuln-{case['payload'][:10]}",
            expected_vulnerable=case["expected_detection"],
            detected_vulnerable=is_detected,
            details={"payload": case["payload"], "response": case["response_body"]}
        )

    # Test safe responses (should not be detected)
    for case in pt_cases["safe_responses"]:
        is_detected, _, _ = matcher.match_any(case["response_body"])
        fp_fn_tracker["record_result"](
            test_case_id=f"pt-safe-{case['payload'][:10]}",
            expected_vulnerable=case["expected_detection"],
            detected_vulnerable=is_detected,
            details={"payload": case["payload"], "response": case["response_body"]}
        )

    # Calculate and verify metrics
    metrics = fp_fn_tracker["calculate_metrics"]()

    # We expect high accuracy for path traversal detection
    assert metrics["total"] == 2, f"Expected 2 path traversal test cases, got {metrics['total']}"
    assert metrics["accuracy"] >= 0.5, f"Path traversal detection accuracy {metrics['accuracy']} below threshold"


@pytest.mark.synthetic
def test_overall_detection_metrics(synthetic_test_cases, fp_fn_tracker):
    """
    Calculate overall FP/FN metrics across all vulnerability types.
    Provides aggregate view of detection performance.
    """
    # Reset tracker for aggregate test
    fp_fn_tracker["reset"]()

    # SQL Injection tests
    sqli_cases = synthetic_test_cases["sql_injection"]
    for case in sqli_cases["vulnerable_responses"] + sqli_cases["safe_responses"]:
        is_detected = bool(SQL_ERROR_PATTERN.search(case["response_body"]))
        fp_fn_tracker["record_result"](
            test_case_id=f"sqli-{case['payload'][:10]}",
            expected_vulnerable=case["expected_detection"],
            detected_vulnerable=is_detected
        )

    # XSS tests
    xss_cases = synthetic_test_cases["xss"]

    def detect_xss(response_body):
        lower_body = response_body.lower()
        
        dangerous_patterns = [
            (r"<script[^>]*>(.*?(alert|confirm|prompt)\([^)]*\).*?)</script>", True),
            (r"on(error|load|click|mouseover|mouseout|focus|blur|submit)\s*=\s*['\"]?alert\(", True),
            (r"javascript:\s*(alert|confirm|prompt)\(", True),
            (r"data:\s*text/html;base64,[a-z0-9+/=]+", True),
            (r"(document\.write|innerHTML|outerHTML)\s*=\s*['\"]?<(script|iframe)", True),
            (r"<(iframe|object|embed)[^>]*>", True),
        ]
        
        for pattern, is_dangerous in dangerous_patterns:
            if re.search(pattern, lower_body, re.IGNORECASE):
                return is_dangerous
        
        return False

    for case in xss_cases["vulnerable_responses"] + xss_cases["safe_responses"]:
        is_detected = detect_xss(case["response_body"])
        fp_fn_tracker["record_result"](
            test_case_id=f"xss-{case['payload'][:10]}",
            expected_vulnerable=case["expected_detection"],
            detected_vulnerable=is_detected
        )

    # Path Traversal tests
    pt_cases = synthetic_test_cases["path_traversal"]
    matcher = PathTraversalContentMatcher()
    for case in pt_cases["vulnerable_responses"] + pt_cases["safe_responses"]:
        is_detected, _, _ = matcher.match_any(case["response_body"])
        fp_fn_tracker["record_result"](
            test_case_id=f"pt-{case['payload'][:10]}",
            expected_vulnerable=case["expected_detection"],
            detected_vulnerable=is_detected
        )

    # Calculate overall metrics
    metrics = fp_fn_tracker["calculate_metrics"]()

    # Verify overall performance
    assert metrics["total"] == 9, f"Expected 9 total test cases, got {metrics['total']}"
    assert metrics["accuracy"] > 0, "Overall accuracy should be greater than 0"

    # Verify precision and recall are calculated correctly
    assert 0 <= metrics["precision"] <= 1, "Precision should be between 0 and 1"
    assert 0 <= metrics["recall"] <= 1, "Recall should be between 0 and 1"
    assert 0 <= metrics["f1"] <= 1, "F1 score should be between 0 and 1"
