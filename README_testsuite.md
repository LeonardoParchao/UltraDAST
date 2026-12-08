# Test Suite for random_scanner.py

Comprehensive test suite for the ULTRA-DAST security scanner, including unit tests, integration tests, and synthetic test cases for vulnerability detection validation.

## Test Suite Structure

```
tests/
├── conftest.py                    # Pytest configuration and fixtures
├── pytest.ini                     # Pytest configuration
├── requirements.txt               # Test dependencies
├── unit/                          # Unit tests
│   ├── test_utils.py             # Utility function tests (27 tests)
│   ├── test_request_deduplicator.py  # RequestDeduplicator tests (33 tests)
│   └── test_negative_control.py  # NegativeControlFramework tests (25 tests)
├── synthetic/                     # Synthetic test cases for vulnerability detection
│   ├── test_sqli_detection.py    # SQL Injection detection tests (13 tests)
│   ├── test_xss_detection.py     # XSS detection tests (17 tests)
│   └── test_path_traversal_detection.py  # Path Traversal detection tests (13 tests)
├── integration/                   # Integration tests
│   └── test_detection_engines.py # Component integration tests (4 tests)
├── benchmark/                     # NEW: Benchmark validation tests
│   ├── conftest.py               # Benchmark-specific fixtures
│   ├── ground_truth/             # Ground truth databases (Juice Shop, DVWA, WebGoat)
│   ├── targets/                  # Test target harnesses
│   ├── test_ground_truth_validation.py  # Ground truth validation tests
│   ├── test_feature_isolation.py # Feature isolation tests
│   ├── test_statistical_validation.py  # Statistical validation tests
│   ├── test_reproducibility.py   # Reproducibility tests
│   └── test_comparative_analysis.py  # Comparative analysis framework
├── benchmark_results/             # Benchmark test results storage
├── reports/                       # Test reports directory
│   └── coverage/                 # Coverage reports
├── test_fp_fn_metrics.py         # Synthetic tests summary
└── README.md                     # This file
```

## Installation

Install test dependencies:

```bash
pip install -r tests/requirements.txt
```

## Running Tests

### Run All Tests

```bash
pytest tests/
```

### Run Specific Test Categories

```bash
# Unit tests only
pytest tests/ -m unit

# Synthetic tests only
pytest tests/ -m synthetic

# Integration tests only
pytest tests/ -m integration

# Benchmark validation tests only
pytest tests/benchmark/ -m benchmark

# Statistical validation tests only
pytest tests/benchmark/ -m statistical
```

### Run with Coverage

```bash
pytest tests/ --cov=random_scanner --cov-report=html
```

Coverage report will be generated in `tests/reports/coverage/`

## Test Summary

**Total Tests: 132+ (existing) + 40+ (new benchmark tests)**

### Unit Tests (85 tests)
- **test_utils.py (27 tests)**: Shannon entropy, session cookie detection, URL masking, response normalization
- **test_request_deduplicator.py (33 tests)**: Request/response deduplication, normalization, statistics tracking
- **test_negative_control.py (25 tests)**: False positive detection, response comparison, control payload validation

### Synthetic Tests (43 tests)
- **test_sqli_detection.py (13 tests)**: SQL Injection detection for MySQL, PostgreSQL, Oracle, MSSQL, blind techniques
- **test_xss_detection.py (17 tests)**: XSS detection for script tags, event handlers, protocols, DOM-based XSS
- **test_path_traversal_detection.py (13 tests)**: Path traversal detection for /etc/passwd, win.ini, encoding bypasses

### Integration Tests (4 tests)
- **test_detection_engines.py (4 tests)**: Component integration, deduplication with detection, negative control integration

### Benchmark Validation Tests (40+ tests)
- **test_ground_truth_validation.py (13 tests)**: Ground truth validation, metrics calculation, confidence intervals
- **test_feature_isolation.py (9 tests)**: Feature isolation tests for FP/FN reduction mechanisms
- **test_statistical_validation.py (10 tests)**: Statistical analysis, hypothesis testing, power analysis
- **test_reproducibility.py (5 tests)**: Reproducibility tests across multiple runs
- **test_comparative_analysis.py (2 tests)**: Comparative analysis framework (optional)

## Test Results

All 132 tests pass successfully:

```
132 passed in ~4.2s
```

## Adding New Tests

See the test files for examples of how to write unit and synthetic tests.

## License

This test suite is part of the ULTRA-DAST project. See main project license for details.
