"""
Unit tests for SemanticPolyglotEvasionEngine and ContextAwareSemanticMutator.
Tests advanced WAF evasion and payload obfuscation.
"""

import pytest
from random_scanner import SemanticPolyglotEvasionEngine, ContextAwareSemanticMutator


class TestSemanticPolyglotEvasionEngine:
    """Tests for SemanticPolyglotEvasionEngine."""

    @pytest.mark.unit
    def test_semantic_evasion_init(self):
        """Test initialization."""
        engine = SemanticPolyglotEvasionEngine()
        assert engine is not None

    @pytest.mark.unit
    def test_apply_semantic_polyglots_sqli(self):
        """Test SQLi polyglot application."""
        engine = SemanticPolyglotEvasionEngine()
        
        payload = "' OR 1=1--"
        mutated = engine.apply_semantic_polyglots(payload, waf_type='generic', injection_context='sql')
        
        assert mutated is not None
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_apply_semantic_polyglots_xss(self):
        """Test XSS polyglot application."""
        engine = SemanticPolyglotEvasionEngine()
        
        payload = "<script>alert(1)</script>"
        mutated = engine.apply_semantic_polyglots(payload, waf_type='generic', injection_context='xss')
        
        assert mutated is not None
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_apply_semantic_polyglots_command(self):
        """Test command injection polyglot application."""
        engine = SemanticPolyglotEvasionEngine()
        
        payload = "; whoami"
        mutated = engine.apply_semantic_polyglots(payload, waf_type='generic', injection_context='command')
        
        assert mutated is not None
        assert len(mutated) > 0


class TestContextAwareSemanticMutator:
    """Tests for ContextAwareSemanticMutator."""

    @pytest.mark.unit
    def test_context_mutator_init(self):
        """Test initialization."""
        mutator = ContextAwareSemanticMutator()
        assert mutator is not None

    @pytest.mark.unit
    def test_mutate_sql_payload_mysql(self):
        """Test SQL payload mutation for MySQL."""
        mutator = ContextAwareSemanticMutator()
        
        payload = "' OR 1=1--"
        mutated = mutator.mutate_sql_payload(payload, "mysql", "generic")
        
        assert mutated is not None
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_mutate_sql_payload_postgresql(self):
        """Test SQL payload mutation for PostgreSQL."""
        mutator = ContextAwareSemanticMutator()
        
        payload = "' OR 1=1--"
        mutated = mutator.mutate_sql_payload(payload, "postgresql", "generic")
        
        assert mutated is not None
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_mutate_sql_payload_oracle(self):
        """Test SQL payload mutation for Oracle."""
        mutator = ContextAwareSemanticMutator()
        
        payload = "' OR 1=1--"
        mutated = mutator.mutate_sql_payload(payload, "oracle", "generic")
        
        assert mutated is not None
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_max_variants_limit(self):
        """Test that max_variants limits output."""
        mutator = ContextAwareSemanticMutator()
        
        payload = "' OR 1=1--"
        variants = mutator.mutate_sql_payload(payload, "mysql", "generic", max_variants=5)
        
        assert variants is not None
        # Should return list with at most 5 variants
        if isinstance(variants, list):
            assert len(variants) <= 5
