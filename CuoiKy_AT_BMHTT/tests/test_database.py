import sqlite3

from src.database import get_db_connection, init_db


def test_database_schema_and_basic_queries(tmp_path):
    db_path = tmp_path / "schema.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert {"capec_patterns", "sast_findings", "mapping_results"} <= tables
        connection.execute(
            "INSERT INTO capec_patterns VALUES (?, ?, ?, ?, ?)",
            ("CAPEC-1", "Test", "Description", "Mitigation", '["CWE-79"]'),
        )
        connection.commit()
        assert connection.execute(
            "SELECT capec_id FROM capec_patterns"
        ).fetchone()[0] == "CAPEC-1"
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "INSERT INTO capec_patterns VALUES (?, ?, ?, ?, ?)",
                ("CAPEC-1", "Duplicate", "x", "y", "[]"),
            )
    finally:
        connection.close()


def test_mapping_results_schema_migrates_existing_database(tmp_path):
    db_path = tmp_path / "legacy.db"
    connection = get_db_connection(db_path)
    connection.execute(
        """CREATE TABLE mapping_results (
            mapping_id INTEGER PRIMARY KEY,
            finding_id INTEGER,
            method_name TEXT,
            mapped_capec_id TEXT,
            confidence_score REAL,
            analyst_status TEXT DEFAULT 'Pending',
            analyst_corrected_capec TEXT
        )"""
    )
    connection.commit()
    connection.close()

    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(mapping_results)")
        }
        assert {
            "remediation", "updated_at", "explanation_terms", "routing_decision"
        } <= columns
    finally:
        connection.close()


import pytest
