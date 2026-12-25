"""Unit, integration, and negative tests for the DT080 pipeline."""

from __future__ import annotations

import json

import pandas as pd
import pytest
from sklearn.feature_extraction.text import TfidfVectorizer

from src.database import get_db_connection
from src.ingest import ingest_and_split_data
from src.mapping import improved_tfidf_mapping


def test_db_connection(tmp_path):
    """A database connection should execute a basic SQLite query."""

    database_path = tmp_path / "test.db"
    connection = get_db_connection(database_path)
    try:
        result = connection.execute("SELECT 1").fetchone()
        assert result[0] == 1
    finally:
        connection.close()


def test_ingest_deduplication(tmp_path):
    """Duplicate findings should be removed before persistence."""

    report_path = tmp_path / "sast_reports.json"
    database_path = tmp_path / "sast_mapping.db"
    reports = [
        {
            "tool_name": "Semgrep",
            "rule_id": "python.sql-injection",
            "file_path": "src/example.py",
            "line_number": 10,
            "raw_cwe": "CWE-89",
            "message": "User input reaches a SQL query.",
            "ground_truth_capec": "CAPEC-66",
        },
        {
            "tool_name": "Semgrep",
            "rule_id": "python.sql-injection",
            "file_path": "src/example.py",
            "line_number": 10,
            "raw_cwe": "CWE-89",
            "message": "User input reaches a SQL query.",
            "ground_truth_capec": "CAPEC-66",
        },
        {
            "tool_name": "Bandit",
            "rule_id": "B105",
            "file_path": "src/config.py",
            "line_number": 5,
            "raw_cwe": "CWE-798",
            "message": "A hard-coded credential was found.",
            "ground_truth_capec": "CAPEC-15",
        },
    ]
    report_path.write_text(
        json.dumps(reports, ensure_ascii=False),
        encoding="utf-8",
    )

    counts = ingest_and_split_data(report_path, database_path)
    assert counts["initial_count"] == 3
    assert counts["deduplicated_count"] == 2

    connection = get_db_connection(database_path)
    try:
        count = connection.execute(
            "SELECT COUNT(*) FROM sast_findings"
        ).fetchone()[0]
        assert count == 2
    finally:
        connection.close()


@pytest.mark.parametrize("message", ["", None])
def test_mapping_negative_input(message):
    """Empty finding descriptions should not crash TF-IDF mapping."""

    corpus = pd.DataFrame(
        {
            "capec_id": ["CAPEC-66"],
            "description": ["SQL injection through unsafe query input"],
        }
    )
    vectorizer = TfidfVectorizer()
    tfidf_matrix = vectorizer.fit_transform(corpus["description"])

    mapped_capec, confidence_score = improved_tfidf_mapping(
        message,
        corpus,
        vectorizer,
        tfidf_matrix,
    )

    assert mapped_capec is None or mapped_capec == ""
    assert confidence_score == 0.0
