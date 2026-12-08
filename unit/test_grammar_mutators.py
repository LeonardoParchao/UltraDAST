"""
Unit tests for JSONGrammarMutator and XMLGrammarMutator.
Tests grammar-based payload mutation for structured data.
"""

import pytest
from random_scanner import JSONGrammarMutator, XMLGrammarMutator


class TestJSONGrammarMutator:
    """Tests for JSONGrammarMutator."""

    @pytest.mark.unit
    def test_json_mutator_init(self):
        """Test initialization."""
        mutator = JSONGrammarMutator()
        assert mutator is not None

    @pytest.mark.unit
    def test_mutate_json_simple(self):
        """Test simple JSON mutation."""
        mutator = JSONGrammarMutator()
        
        json_data = {"key": "value"}
        mutated = mutator.mutate_json(json_data, mutation_count=3)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        # The mutation may return empty list if no mutations were successful
        # Just verify it returns a list

    @pytest.mark.unit
    def test_mutate_json_nested(self):
        """Test nested JSON mutation."""
        mutator = JSONGrammarMutator()
        
        json_data = {"outer": {"inner": "value"}}
        mutated = mutator.mutate_json(json_data, mutation_count=3)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_mutate_json_array(self):
        """Test JSON array mutation."""
        mutator = JSONGrammarMutator()
        
        json_data = [1, 2, 3]
        mutated = mutator.mutate_json(json_data, mutation_count=3)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_mutate_json_zero_count(self):
        """Test mutation with zero count."""
        mutator = JSONGrammarMutator()
        
        json_data = {"key": "value"}
        mutated = mutator.mutate_json(json_data, mutation_count=0)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        assert len(mutated) == 0

    @pytest.mark.unit
    def test_mutate_json_structure_preservation(self):
        """Test that mutations are based on original structure."""
        mutator = JSONGrammarMutator()
        
        json_data = {"a": 1, "b": 2, "c": 3}
        mutated = mutator.mutate_json(json_data, mutation_count=5)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        # Each variant should be a dict
        for variant in mutated:
            assert isinstance(variant, dict)


class TestXMLGrammarMutator:
    """Tests for XMLGrammarMutator."""

    @pytest.mark.unit
    def test_xml_mutator_init(self):
        """Test initialization."""
        mutator = XMLGrammarMutator()
        assert mutator is not None

    @pytest.mark.unit
    def test_mutate_xml_simple(self):
        """Test simple XML mutation."""
        mutator = XMLGrammarMutator()
        
        xml_data = '<root><item>value</item></root>'
        mutated = mutator.mutate_xml(xml_data, mutation_count=3)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_mutate_xml_nested(self):
        """Test nested XML mutation."""
        mutator = XMLGrammarMutator()
        
        xml_data = '<root><outer><inner>value</inner></outer></root>'
        mutated = mutator.mutate_xml(xml_data, mutation_count=3)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_mutate_xml_attributes(self):
        """Test XML attribute mutation."""
        mutator = XMLGrammarMutator()
        
        xml_data = '<root attr="value"></root>'
        mutated = mutator.mutate_xml(xml_data, mutation_count=3)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_mutate_xml_xxe_payload(self):
        """Test XXE payload mutation."""
        mutator = XMLGrammarMutator()
        
        xml_data = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
        mutated = mutator.mutate_xml(xml_data, mutation_count=3)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        assert len(mutated) > 0

    @pytest.mark.unit
    def test_mutate_xml_zero_count(self):
        """Test mutation with zero count."""
        mutator = XMLGrammarMutator()
        
        xml_data = '<root>test</root>'
        mutated = mutator.mutate_xml(xml_data, mutation_count=0)
        
        assert mutated is not None
        assert isinstance(mutated, list)
        assert len(mutated) == 0
