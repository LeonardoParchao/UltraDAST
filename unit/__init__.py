"""
Unit tests for random_scanner.py

This package contains unit tests for individual components and functions
in the random_scanner module. Unit tests focus on testing isolated pieces
of functionality without external dependencies.

Test Modules:
- test_utils.py: Tests for utility functions including:
  * Shannon entropy calculation
  * Session cookie detection
  * URL masking
  * Response normalization
  * (27 tests total)

- test_request_deduplicator.py: Tests for request/response deduplication:
  * URL normalization
  * Header/body/cookie normalization
  * Request signature generation
  * LRU cache eviction
  * Statistics tracking
  * (33 tests total)

- test_negative_control.py: Tests for false positive detection:
  * Response distinguishability
  * Control payload validation
  * Dynamic content normalization
  * Threshold handling
  * (25 tests total)

- test_advanced_injection_detection.py: Tests for advanced injection detection:
  * SSRF detection (AWS, GCP, Azure metadata)
  * XXE detection (PHP wrappers, external DTDs)
  * NoSQL injection detection
  * OS command injection detection
  * (47 tests total)

- test_path_traversal_advanced.py: Tests for advanced path traversal detection:
  * Linux root file detection
  * Windows file detection
  * Encoded content detection
  * Baseline exclusion
  * (13 tests total)

- test_core_classes.py: Tests for core scanner classes:
  * MaturityLevel enum
  * TimeoutProfile
  * SafeJSONDecoder
  * SecurityWarning
  * SQLiErrorValidator
  * SQLGrammarDetector
  * PathTraversalContentMatcher
  * UserAgentRotator
  * TokenNormalizer
  * BeautifulSoupCache
  * DynamicPayloadGenerator
  * JWTAttack
  * CachedResponse
  * (35 tests total)

- test_html_context_parser.py: Tests for HTML context parsing:
  * HTML text context
  * Attribute context
  * Script/style context
  * DOM XSS context
  * (13 tests total)

- test_semantic_evasion.py: Tests for semantic evasion engines:
  * SemanticPolyglotEvasionEngine
  * ContextAwareSemanticMutator
  * (8 tests total)

- test_grammar_mutators.py: Tests for grammar-based mutators:
  * JSONGrammarMutator
  * XMLGrammarMutator
  * (12 tests total)

- test_request_deduplicator_comprehensive.py: Comprehensive deduplication tests:
  * Configuration testing
  * URL normalization
  * Header normalization
  * Signature generation
  * Statistics tracking
  * (16 tests total)

- test_negative_control_framework.py: Tests for NegativeControlFramework:
  * Control payload retrieval
  * Response similarity testing
  * Threshold handling
  * (10 tests total)

- test_fp_fn_metrics.py: Tests for false positive/negative metrics:
  * SQLi detection metrics
  * XSS detection metrics
  * Path traversal metrics
  * Overall detection metrics
  * (4 tests total)

Total Unit Tests: 230+

Running Unit Tests:
    pytest tests/unit/ -v
    pytest tests/unit/test_utils.py -v
    pytest tests/unit/test_request_deduplicator.py -v
    pytest tests/unit/test_negative_control.py -v
"""
