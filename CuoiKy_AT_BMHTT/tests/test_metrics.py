from src.database import get_db_connection, init_db
from src.metrics import TIME_SAVED_PERCENT, evaluate_metrics


def test_metrics_formulas(tmp_path):
    db_path = tmp_path / "metrics.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.executemany(
        """INSERT INTO sast_findings
           (tool_name, rule_id, file_path, line_number, raw_cwe, message, ground_truth_capec, split_type)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("Semgrep", "a", "a.py", 1, "CWE-1", "a", "CAPEC-1", "train"),
            ("Bandit", "b", "b.py", 2, None, "b", "CAPEC-2", "test"),
        ],
    )
    connection.executemany(
        """INSERT INTO mapping_results
           (finding_id, method_name, mapped_capec_id, confidence_score)
           VALUES (?, ?, ?, ?)""",
        [(1, "Baseline", "CAPEC-1", 1.0), (2, "Baseline", None, 0.0)],
    )
    connection.commit()
    connection.close()
    metrics = evaluate_metrics(db_path)
    baseline = metrics[metrics["method_name"] == "Baseline"].iloc[0]
    assert baseline["test_count"] == 1
    assert baseline["mapping_accuracy"] == 0.0
    assert baseline["coverage"] == 0.0
    assert baseline["time_saved"] == round(TIME_SAVED_PERCENT, 4)


def test_mapping_metrics_accept_any_ground_truth_capec(tmp_path):
    db_path = tmp_path / "multilabel_metrics.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.execute(
        """INSERT INTO sast_findings
           (tool_name, rule_id, file_path, line_number, message,
            ground_truth_capec, split_type)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        ("OWASP", "test", "test.py", 1, "finding",
         "CAPEC-1|CAPEC-2", "test"),
    )
    connection.execute(
        """INSERT INTO mapping_results
           (finding_id, method_name, mapped_capec_id, confidence_score)
           VALUES (1, ?, ?, ?)""",
        ("M1_Direct_CWE", "CAPEC-2", 0.5),
    )
    connection.commit()
    connection.close()

    metrics = evaluate_metrics(db_path)

    assert metrics.iloc[0]["mapping_accuracy"] == 100.0
