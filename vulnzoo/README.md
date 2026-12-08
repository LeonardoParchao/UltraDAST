# VulnZoo Acceptance Test Suite

Comprehensive end-to-end testing for the security scanner using a deterministic, paired, layered test target.

## Overview

VulnZoo is a purpose-built test application that:
- **Deterministic**: Same request, same response (no random tokens or timestamps)
- **Paired**: Every vulnerable endpoint has a safe counterpart
- **Layered**: Spans the full claim space of the scanner

## Components

### 1. VulnZoo Target (`vulnzoo_target.py`)
Flask-based application with 50+ endpoints covering:
- **Injection**: SQLi (error, boolean, time-based, UNION), NoSQL, LDAP, OS command, SSTI, GraphQL
- **Client-side**: Reflected XSS (text, attribute, script-string), DOM XSS, CSP bypass
- **File/path**: Path traversal, PHP wrappers, file upload
- **Request-level**: CRLF, header injection, cache poisoning
- **Server-side**: SSRF, XXE, deserialization
- **Stateful**: Stored XSS, second-order SQLi
- **Concurrency**: Race condition on coupon redemption
- **Auth**: JWT (alg:none, weak secret, algorithm confusion)

### 2. Callback Server (`callback_server.py`)
HTTP callback server for OOB data exfiltration testing:
- Records all inbound callbacks with correlation IDs
- Supports blind SQLi, SSRF, XXE verification
- DNS simulator for DNS-based OOB

### 3. Recording Proxy (`recording_proxy.py`)
HTTP proxy that logs all traffic:
- Records request/response pairs
- Enables maturity level validation
- Provides deduplication statistics

### 4. Acceptance Tests (`test_vulnzoo_acceptance.py`)
Comprehensive test suite validating:
- **Recall**: All vulnerable endpoints detected
- **Precision**: No false positives on safe endpoints
- **Maturity Gating**: Payloads match maturity level constraints
- **Evidence Quality**: Findings include reproducible evidence
- **Determinism**: Same seed produces identical results
- **Resilience**: Handles target failures gracefully
- **Performance**: Completes within time bounds

## Modes

The target supports four modes:
- **full**: All vulnerabilities enabled (default)
- **benign**: Zero vulnerabilities (false-positive testing)
- **waf**: Blocks unencoded payloads (evasion testing)
- **slow**: Adds latency to blind injection candidates

## Running Tests

```bash
# Run all acceptance tests
pytest tests/vulnzoo/test_vulnzoo_acceptance.py -v -m acceptance

# Run specific test
pytest tests/vulnzoo/test_vulnzoo_acceptance.py::TestVulnZooAcceptance::test_target_starts -v

# Run with detailed output
pytest tests/vulnzoo/test_vulnzoo_acceptance.py -v -s
```

## Test Matrix

The acceptance test suite runs:

1. **Recall tests**: Verify all vulnerable endpoints are detected
2. **Precision tests**: Verify safe endpoints are not flagged
3. **Maturity tests**: Verify payload constraints per level (0-3)
4. **Determinism tests**: Verify identical results with same seed
5. **Mode tests**: Benign, WAF, and slow mode validation
6. **Deduplication tests**: Verify effective request deduplication
7. **Evidence tests**: Verify findings include sufficient evidence
8. **Performance tests**: Verify scan completes within bounds

## Limitations

This is a **closed-world** test:
- Tests against known vulnerabilities in the manifest
- Cannot validate real-world detection capability
- Requires manifest accuracy for validity

What it does not cover:
- Real WAF products (only simulation)
- Browser-executed DOM XSS without real browser
- Race conditions requiring specific timing
- Scanner dependency vulnerabilities
- Tool ergonomics or operator safety

## Requirements

- Python 3.10+
- Flask
- pytest
- pytest-asyncio

## Installation

```bash
pip install flask pytest pytest-asyncio
```

## Architecture

```
Scanner -> Recording Proxy -> VulnZoo Target
                     |
                     v
                Callback Server
```

The recording proxy logs all traffic for maturity validation and evidence verification. The callback server records OOB beacons for blind injection confirmation.
