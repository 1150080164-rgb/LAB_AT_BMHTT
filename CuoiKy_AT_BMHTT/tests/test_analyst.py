from src.analyst import approve_mapping, correct_mapping, get_analyst_summary
from src.database import get_db_connection, init_db


def test_analyst_approval_and_correction(tmp_path):
    db_path = tmp_path / "analyst.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.executemany(
        "INSERT INTO capec_patterns (capec_id, name) VALUES (?, ?)",
        [("CAPEC-1", "First pattern"), ("CAPEC-2", "Second pattern")],
    )
    connection.execute(
        "INSERT INTO mapping_results (finding_id, method_name, mapped_capec_id) VALUES (?, ?, ?)",
        (1, "Improved_TFIDF", "CAPEC-1"),
    )
    connection.commit()
    connection.close()
    approve_mapping(1, "CAPEC-1", db_path)
    correct_mapping(1, "CAPEC-2", db_path)
    connection = get_db_connection(db_path)
    try:
        row = connection.execute(
            "SELECT analyst_status, analyst_corrected_capec, updated_at FROM mapping_results"
        ).fetchone()
        assert tuple(row[:2]) == ("Corrected", "CAPEC-2")
        assert row["updated_at"].endswith("+00:00")
        audit = connection.execute(
            """SELECT mapping_id, old_capec_id, new_capec_id, analyst_note
               FROM analyst_audit_log ORDER BY audit_id DESC LIMIT 1"""
        ).fetchone()
        assert tuple(audit) == (1, "CAPEC-1", "CAPEC-2", "")
    finally:
        connection.close()
    assert get_analyst_summary(db_path) == {"Corrected": 1, "total": 1}


def test_analyst_rejects_unknown_capec(tmp_path):
    db_path = tmp_path / "analyst.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.execute(
        "INSERT INTO mapping_results (finding_id, method_name, mapped_capec_id) VALUES (?, ?, ?)",
        (1, "M5_Hybrid_CWE_TFIDF", "CAPEC-1"),
    )
    connection.commit()
    connection.close()

    import pytest

    with pytest.raises(ValueError, match="does not exist"):
        correct_mapping(1, "CAPEC-999", db_path)
