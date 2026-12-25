import json

from src import ingest as ingest_module
from src import metrics as metrics_module
from src import real_datasets
from src.database import get_db_connection, init_db
from src.ingest import (
    generate_mock_reports,
    ingest_and_split_data,
    normalize_bandit,
    normalize_codeql_sarif,
    normalize_semgrep,
)
from src.metrics import export_eda_and_threat_model


def test_multi_tool_generation_deduplication_and_split_isolation(
    tmp_path, monkeypatch
):
    db_path = tmp_path / "mapping.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.executemany(
        "INSERT INTO capec_patterns VALUES (?, ?, ?, ?, ?)",
        [
            ("CAPEC-1", "Injection", "unsafe query input", "", '["CWE-89"]'),
            ("CAPEC-2", "Scripting", "untrusted HTML output", "", '["CWE-79"]'),
        ],
    )
    connection.commit()
    connection.close()
    report_path = tmp_path / "reports.json"
    assert generate_mock_reports(report_path, db_path) == 120
    reports = json.loads(report_path.read_text(encoding="utf-8"))
    assert {"Semgrep", "Bandit", "CodeQL"} <= set(reports)
    counts = ingest_and_split_data(report_path, db_path)
    assert counts["deduplicated_count"] == 105
    connection = get_db_connection(db_path)
    try:
        assert connection.execute("SELECT COUNT(*) FROM sast_findings").fetchone()[0] == 105
        rows = connection.execute(
            "SELECT split_type, tool_name, rule_id, file_path, line_number FROM sast_findings"
        ).fetchall()
        keys = {
            split: {
                (row["tool_name"], row["rule_id"], row["file_path"], row["line_number"])
                for row in rows if row["split_type"] == split
            }
            for split in ("train", "val", "test")
        }
        assert [len(keys[split]) for split in ("train", "val", "test")] == [52, 21, 32]
        assert not keys["train"] & keys["val"]
        assert not keys["train"] & keys["test"]
        assert not keys["val"] & keys["test"]
    finally:
        connection.close()

    monkeypatch.setattr(metrics_module, "RESULTS_DIR", tmp_path / "results")
    quality = export_eda_and_threat_model(db_path, report_path)["data_quality"]
    assert quality["sast_findings_before_deduplication"] == 120
    assert quality["sast_findings_after_deduplication"] == 105
    assert quality["duplicate_findings_removed"] == 15
    assert quality["duplicate_removal_rate_percent"] == 12.5
    assert quality["train_test_leakage"]["pairwise_overlap_count"] == {
        "train_val": 0,
        "train_test": 0,
        "val_test": 0,
    }


def test_native_adapters_extract_common_schema():
    semgrep = normalize_semgrep(
        {
            "results": [
                {
                    "check_id": "python.sql",
                    "path": "app.py",
                    "start": {"line": 8},
                    "extra": {
                        "message": "SQL injection",
                        "metadata": {"cwe": "CWE-89"},
                    },
                    "_ground_truth": "CAPEC-66",
                }
            ]
        }
    )
    bandit = normalize_bandit(
        {
            "results": [
                {
                    "test_id": "B105",
                    "filename": "config.py",
                    "line_number": 4,
                    "issue_text": "hardcoded password",
                    "issue_cwe": {"id": 798},
                    "_ground_truth": "CAPEC-16",
                }
            ]
        }
    )
    codeql = normalize_codeql_sarif(
        {
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "js/sql-injection",
                            "message": {"text": "unsafe query"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "app.js"},
                                        "region": {"startLine": 12},
                                    }
                                }
                            ],
                            "_ground_truth": "CAPEC-66",
                        }
                    ]
                }
            ]
        }
    )
    assert semgrep[0]["file_path"] == "app.py"
    assert semgrep[0]["raw_cwe"] == "CWE-89"
    assert bandit[0]["raw_cwe"] == "798"
    assert codeql[0]["line_number"] == 12
    assert codeql[0]["ground_truth_capec"] == "CAPEC-66"


def test_real_dataset_parsers_keep_complete_catalog_relations(
    tmp_path, monkeypatch
):
    db_path = tmp_path / "catalog.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.executemany(
        "INSERT INTO capec_patterns VALUES (?, ?, ?, ?, ?)",
        [
            (f"CAPEC-{index}", f"Pattern {index}", "description", "", '["CWE-89"]')
            for index in range(1, 5)
        ],
    )
    connection.commit()
    connection.close()

    cwe_path = tmp_path / "cwe.xml"
    cwe_path.write_text(
        """<Weaknesses><Weakness ID="89"><Description>SQL injection</Description>
        <Related_Attack_Pattern CAPEC_ID="1"/>
        <Related_Attack_Pattern CAPEC_ID="2"/>
        <Related_Attack_Pattern CAPEC_ID="3"/>
        <Related_Attack_Pattern CAPEC_ID="4"/>
        </Weakness></Weaknesses>""",
        encoding="utf-8",
    )
    monkeypatch.setattr(real_datasets, "CWE_XML_PATH", cwe_path)
    cwe_rows = real_datasets.parse_cwe_records(db_path)
    assert cwe_rows[0]["ground_truth_capec"].split("|") == [
        "CAPEC-1", "CAPEC-2", "CAPEC-3", "CAPEC-4"
    ]
    assert cwe_rows[0]["ground_truth_source"] == (
        "MITRE_CWE_CAPEC_CATALOG_RELATION"
    )

    nvd_path = tmp_path / "nvd.json"
    nvd_path.write_text(
        json.dumps({
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2026-0001",
                    "descriptions": [{"lang": "en", "value": "SQL injection"}],
                    "weaknesses": [{
                        "description": [{"value": "CWE-89"}]
                    }],
                }
            }]
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(real_datasets, "NVD_PATH", nvd_path)
    nvd_rows = real_datasets.parse_nvd_records(db_path)
    assert nvd_rows[0]["ground_truth_capec"].split("|") == [
        "CAPEC-1", "CAPEC-2", "CAPEC-3", "CAPEC-4"
    ]


def test_owasp_expected_results_parser_uses_official_cwe_and_full_capecs(
    tmp_path
):
    db_path = tmp_path / "owasp.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.executemany(
        "INSERT INTO capec_patterns VALUES (?, ?, ?, ?, ?)",
        [
            (f"CAPEC-{index}", f"Pattern {index}", "description", "", '["CWE-22"]')
            for index in range(1, 5)
        ],
    )
    connection.commit()
    connection.close()
    expected = tmp_path / "expectedresults.csv"
    expected.write_text(
        "# test name, category, real vulnerability, cwe\n"
        "BenchmarkTest00001,pathtraver,true,22\n"
        "BenchmarkTest00002,pathtraver,false,22\n",
        encoding="utf-8",
    )

    labels = real_datasets.load_owasp_expected_results(db_path, expected)

    assert labels["benchmarktest00001"]["raw_cwe"] == "CWE-22"
    assert labels["benchmarktest00001"]["real_vulnerability"] is True
    assert labels["benchmarktest00001"]["ground_truth_capec"].split("|") == [
        "CAPEC-1", "CAPEC-2", "CAPEC-3", "CAPEC-4"
    ]
    assert labels["benchmarktest00001"]["ground_truth_source"] == (
        "OWASP_EXPECTED_CWE_PLUS_MITRE_CAPEC"
    )
    assert labels["benchmarktest00002"]["real_vulnerability"] is False


def test_ingest_joins_real_scan_to_owasp_expected_testcase(tmp_path, monkeypatch):
    db_path = tmp_path / "joined.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.execute(
        "INSERT INTO capec_patterns VALUES (?, ?, ?, ?, ?)",
        ("CAPEC-1", "Path traversal", "path input", "", '["CWE-22"]'),
    )
    connection.commit()
    connection.close()

    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    (raw_dir / "bandit_benchmark.json").write_text(
        json.dumps({
            "results": [{
                "filename": "BenchmarkTest00001.py",
                "line_number": 10,
                "test_id": "B108",
                "issue_text": "Potential path traversal",
                "issue_cwe": {"id": 22},
            }, {
                "filename": "unmatched.py",
                "line_number": 11,
                "test_id": "B999",
                "issue_text": "Unmatched scan result",
                "issue_cwe": {},
            }]
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(ingest_module, "RAW_DIR", raw_dir)
    monkeypatch.setattr(
        ingest_module,
        "parse_cwe_records",
        lambda _db: [{
            "finding_id": "CWE:CWE-22", "dataset_name": "MITRE_CWE_CAPEC",
            "tool_name": "MITRE-CWE", "rule_id": "CWE-22",
            "file_path": "mitre/cwe.xml", "line_number": 0,
            "raw_cwe": "CWE-22", "message": "Path traversal",
            "ground_truth_capec": "CAPEC-1", "source_url": "mitre",
        }],
    )
    monkeypatch.setattr(
        ingest_module,
        "parse_nvd_records",
        lambda _db: [{
            "finding_id": "CVE:CVE-2026-1", "dataset_name": "NIST_NVD_CVE",
            "tool_name": "NIST-NVD", "rule_id": "CVE-2026-1",
            "file_path": "nvd/cve.json", "line_number": 0,
            "raw_cwe": "CWE-22", "message": "Path traversal",
            "ground_truth_capec": "CAPEC-1", "source_url": "nvd",
        }],
    )
    monkeypatch.setattr(
        ingest_module,
        "load_owasp_expected_results",
        lambda _db: {
            "benchmarktest00001": {
                "benchmark_test_id": "BenchmarkTest00001",
                "real_vulnerability": True,
                "raw_cwe": "CWE-22",
                "ground_truth_capec": "CAPEC-1",
                "ground_truth_source": "OWASP_EXPECTED_CWE_PLUS_MITRE_CAPEC",
                "source_url": "owasp expected results",
            }
        },
    )

    ingest_module.ingest_real_datasets(db_path)

    connection = get_db_connection(db_path)
    try:
        row = connection.execute(
            """SELECT dataset_name, raw_cwe, ground_truth_capec,
                      ground_truth_source, split_group_key
               FROM sast_findings WHERE tool_name = 'Bandit'"""
        ).fetchone()
        assert row["dataset_name"] == "OWASP_BENCHMARK_PYTHON"
        assert row["raw_cwe"] == "CWE-22"
        assert row["ground_truth_capec"] == "CAPEC-1"
        assert row["ground_truth_source"] == (
            "OWASP_EXPECTED_CWE_PLUS_MITRE_CAPEC"
        )
        assert row["split_group_key"] == "BenchmarkTest00001"
    finally:
        connection.close()
