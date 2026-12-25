"""SQLite database helpers for the SAST-to-CAPEC mapping pipeline."""

from __future__ import annotations

import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "sast_mapping.db"


def get_db_connection(
    db_path: str | Path = DEFAULT_DB_PATH,
) -> sqlite3.Connection:
    """Open a SQLite connection configured for the project database.

    The parent directory is created when necessary so a fresh checkout can
    initialize its database without requiring a separate setup step.
    """

    database_path = Path(db_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db(db_path: str | Path = DEFAULT_DB_PATH) -> None:
    """Create the database tables if they do not already exist."""

    schema = """
    CREATE TABLE IF NOT EXISTS capec_patterns (
        capec_id TEXT PRIMARY KEY,
        name TEXT,
        description TEXT,
        mitigations TEXT,
        related_cwes TEXT
    );

    CREATE TABLE IF NOT EXISTS sast_findings (
        finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
        tool_name TEXT,
        rule_id TEXT,
        file_path TEXT,
        line_number INTEGER,
        raw_cwe TEXT,
        message TEXT,
        ground_truth_capec TEXT,
        split_type TEXT,
        dataset_name TEXT,
        finding_id_text TEXT,
        source_url TEXT,
        project_name TEXT,
        canonical_issue_key TEXT,
        ground_truth_source TEXT,
        split_group_key TEXT
    );

    CREATE TABLE IF NOT EXISTS mapping_results (
        mapping_id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER,
        method_name TEXT,
        mapped_capec_id TEXT,
        confidence_score REAL,
        analyst_status TEXT DEFAULT 'Pending',
        analyst_corrected_capec TEXT,
        remediation TEXT,
        updated_at TEXT,
        explanation_terms TEXT,
        routing_decision TEXT,
        tau_star REAL
    );

    CREATE TABLE IF NOT EXISTS analyst_audit_log (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        mapping_id INTEGER NOT NULL,
        old_capec_id TEXT,
        new_capec_id TEXT,
        analyst_note TEXT NOT NULL DEFAULT '',
        timestamp TEXT NOT NULL,
        FOREIGN KEY (mapping_id) REFERENCES mapping_results(mapping_id)
    );
    """

    connection = get_db_connection(db_path)
    try:
        connection.executescript(schema)
        mapping_columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(mapping_results)")
        }
        sast_columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(sast_findings)")
        }
        sast_migrations = {
            "dataset_name": "TEXT",
            "finding_id_text": "TEXT",
            "source_url": "TEXT",
            "project_name": "TEXT",
            "canonical_issue_key": "TEXT",
            "ground_truth_source": "TEXT",
            "split_group_key": "TEXT",
        }
        for column, column_type in sast_migrations.items():
            if column not in sast_columns:
                connection.execute(
                    f"ALTER TABLE sast_findings ADD COLUMN {column} {column_type}"
                )
        migrations = {
            "remediation": "TEXT",
            "updated_at": "TEXT",
            "explanation_terms": "TEXT",
            "routing_decision": "TEXT",
            "tau_star": "REAL",
        }
        for column, column_type in migrations.items():
            if column not in mapping_columns:
                connection.execute(
                    f"ALTER TABLE mapping_results ADD COLUMN {column} {column_type}"
                )
        connection.execute(
            """CREATE INDEX IF NOT EXISTS idx_sast_dataset_split
               ON sast_findings(dataset_name, split_type)"""
        )
        connection.execute(
            """CREATE UNIQUE INDEX IF NOT EXISTS idx_sast_finding_text
               ON sast_findings(finding_id_text)
               WHERE finding_id_text IS NOT NULL"""
        )
        connection.execute(
            """CREATE INDEX IF NOT EXISTS idx_mapping_finding_method
               ON mapping_results(finding_id, method_name)"""
        )
        connection.execute(
            """CREATE UNIQUE INDEX IF NOT EXISTS idx_mapping_unique_method
               ON mapping_results(finding_id, method_name)"""
        )
        connection.commit()
    finally:
        connection.close()


if __name__ == "__main__":
    init_db()
