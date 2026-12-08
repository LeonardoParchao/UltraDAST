"""
Synthetic test cases for SQL Injection detection.
Tests the scanner's ability to detect SQLi vulnerabilities and avoid false positives.
"""

import pytest
from random_scanner import SQL_ERROR_PATTERN


class TestSQLiSyntheticCases:
    """Synthetic test cases for SQL Injection detection."""

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_mysql_error(self):
        """Test detection of MySQL error-based SQLi."""
        response_body = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect MySQL error-based SQLi"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_postgresql_error(self):
        """Test detection of PostgreSQL error-based SQLi."""
        response_body = "ERROR: syntax error at or near OR"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect PostgreSQL error-based SQLi"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_oracle_error(self):
        """Test detection of Oracle error-based SQLi."""
        response_body = "ORA-01756: quoted string not properly terminated"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect Oracle error-based SQLi"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_mssql_error(self):
        """Test detection of MS SQL Server error-based SQLi."""
        response_body = "Incorrect syntax near 'OR'"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect MS SQL Server error-based SQLi"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_sqlstate_error(self):
        """Test detection of SQLSTATE error format."""
        response_body = "SQLSTATE[42000]: Syntax error or access violation"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect SQLSTATE error"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_safe_input_validation(self):
        """Test that proper input validation is not flagged as SQLi."""
        response_body = "Invalid input parameter"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is False, "Should not flag safe input validation as SQLi"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_safe_escaped_output(self):
        """Test that escaped SQL in documentation is not flagged."""
        response_body = "Example query: SELECT * FROM users WHERE id = '1'"
        payload = "1"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is False, "Should not flag SQL in documentation as SQLi"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_safe_json_response(self):
        """Test that JSON error responses without SQL errors are not flagged."""
        response_body = '{"error": "Invalid request", "code": 400}'
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is False, "Should not flag generic JSON errors as SQLi"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_odbc_error(self):
        """Test detection of ODBC error format."""
        response_body = "[Microsoft][ODBC SQL Server Driver][SQL Server]Incorrect syntax near"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect ODBC error"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_unclosed_quotation(self):
        """Test detection of unclosed quotation error."""
        response_body = "Unclosed quotation mark after the character string"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect unclosed quotation error"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_safe_parameterized_query(self):
        """Test that parameterized queries are not flagged."""
        response_body = "User created successfully"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is False, "Should not flag parameterized queries as SQLi"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_warning_mysql(self):
        """Test detection of MySQL warning format."""
        response_body = "Warning: mysql_fetch_array() expects parameter"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect MySQL warning"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_safe_no_special_chars(self):
        """Test that normal input without special chars is not flagged."""
        response_body = "User john found"
        payload = "john"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is False, "Should not flag normal input as SQLi"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_line_number_error(self):
        """Test detection of line number in error."""
        response_body = "at line 42 in your SQL syntax"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect line number error"

    @pytest.mark.synthetic
    @pytest.mark.unit
    def test_sqli_vulnerable_sqlite_error(self):
        """Test detection of SQLite error."""
        response_body = "SQLite error: near \"OR\": syntax error"
        payload = "' OR 1=1--"

        is_detected = bool(SQL_ERROR_PATTERN.search(response_body))
        assert is_detected is True, "Should detect SQLite error"
