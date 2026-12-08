"""
Test suite for random_scanner.py

This package contains comprehensive tests for the security scanner,
including unit tests, integration tests, synthetic tests, and acceptance tests.

Test Categories:
- unit/: Unit tests for individual components (230+ tests)
- integration/: Integration tests for detection engines
- synthetic/: Synthetic detection tests for specific vulnerability patterns
- vulnzoo/: VulnZoo acceptance test suite for end-to-end validation

VulnZoo Acceptance Tests:
The VulnZoo suite provides comprehensive end-to-end testing using a
deterministic, paired, layered test target. It validates:
- Recall: All vulnerable endpoints are detected
- Precision: No false positives on safe endpoints
- Maturity Gating: Payloads match maturity level constraints
- Evidence Quality: Findings include reproducible evidence
- Determinism: Same seed produces identical results
- Resilience: Handles target failures gracefully
- Performance: Completes within time bounds

Components:
- vulnzoo_target.py: Flask-based test application with 50+ endpoints
- callback_server.py: HTTP/DNS callback server for OOB testing
- recording_proxy.py: HTTP proxy for traffic logging
- test_vulnzoo_acceptance.py: Comprehensive acceptance test suite

Running Tests:
    pytest tests/ -v                    # Run all tests
    pytest tests/unit/ -v               # Run unit tests only
    pytest tests/vulnzoo/ -v -m acceptance  # Run acceptance tests
    python run_all_tests.py             # Run all tests with report generation
"""
