import json

from src.analyst import correct_mapping
from src.dashboard import load_mapping_detail, load_mapping_rows
from src.database import get_db_connection, init_db


def test_dashboard_reads_live_mapping_id_and_corrected_status(tmp_path):
    db_path = tmp_path / "dashboard.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.execute(
        "INSERT INTO capec_patterns (capec_id, name, mitigations) VALUES (?, ?, ?)",
        ("CAPEC-1", "SQL injection", "Use parameterized queries"),
    )
    connection.execute(
        """INSERT INTO sast_findings
           (tool_name, rule_id, file_path, line_number, message,
            dataset_name, split_type, project_name)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        ("Bandit", "B608", "app.py", 8, "Query built with input",
         "REAL_SAST_SCANS", "inference", "sample-project"),
    )
    finding_id = connection.execute(
        "SELECT finding_id FROM sast_findings"
    ).fetchone()[0]
    connection.execute(
        """INSERT INTO mapping_results
           (finding_id, method_name, mapped_capec_id, confidence_score,
            tau_star, routing_decision, explanation_terms, remediation)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (finding_id, "M5_Hybrid_CWE_TFIDF", "CAPEC-1", 0.3, 0.5,
         "PRIORITY_HUMAN_REVIEW", json.dumps([{"term": "query", "weight": 0.2}]),
         "Use parameterized queries"),
    )
    connection.commit()
    mapping_id = connection.execute(
        "SELECT mapping_id FROM mapping_results"
    ).fetchone()[0]
    connection.close()

    rows = load_mapping_rows(db_path=db_path)
    detail = load_mapping_detail(mapping_id, db_path)
    assert rows.iloc[0]["mapping_id"] == mapping_id
    assert rows.iloc[0]["routing_decision"] == "PRIORITY_HUMAN_REVIEW"
    assert detail["remediation"] == "Use parameterized queries"

    correct_mapping(mapping_id, "CAPEC-1", db_path, analyst_note="verified")
    connection = get_db_connection(db_path)
    try:
        audit = connection.execute(
            "SELECT mapping_id, analyst_note FROM analyst_audit_log"
        ).fetchone()
        assert tuple(audit) == (mapping_id, "verified")
    finally:
        connection.close()
