from src.database import get_db_connection, init_db
from src.metrics import evaluate_metrics


def test_metrics_ignore_train_rows(tmp_path):
    db_path = tmp_path / "test_only.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.executemany(
        """INSERT INTO sast_findings
           (tool_name, rule_id, file_path, line_number, raw_cwe, message,
            ground_truth_capec, split_type)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("Semgrep", "train", "a.py", 1, "CWE-1", "train", "CAPEC-1", "train"),
            ("Semgrep", "test", "b.py", 2, "CWE-2", "test", "CAPEC-2", "test"),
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

    result = evaluate_metrics(db_path)
    baseline = result[result["method_name"] == "Baseline"].iloc[0]
    assert baseline["test_count"] == 1
    assert baseline["mapped_findings"] == 0
    assert baseline["mapping_accuracy"] == 0.0
    assert baseline["coverage"] == 0.0


def test_metrics_accuracy_ignores_unlabeled_test_findings(tmp_path):
    db_path = tmp_path / "unlabeled.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.executemany(
        """INSERT INTO sast_findings
           (tool_name, rule_id, file_path, line_number, raw_cwe, message,
            ground_truth_capec, split_type)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("Semgrep", "a", "a.py", 1, None, "native", "", "test"),
            ("Semgrep", "b", "b.py", 2, None, "benchmark", "CAPEC-2", "test"),
        ],
    )
    connection.executemany(
        """INSERT INTO mapping_results
           (finding_id, method_name, mapped_capec_id, confidence_score)
           VALUES (?, ?, ?, ?)""",
        [(1, "Baseline", "CAPEC-1", 1.0), (2, "Baseline", "CAPEC-2", 1.0)],
    )
    connection.commit()
    connection.close()

    baseline = evaluate_metrics(db_path).query(
        "method_name == 'Baseline'"
    ).iloc[0]
    assert baseline["test_count"] == 2
    assert baseline["labeled_test_count"] == 1
    assert baseline["mapping_accuracy"] == 100.0
