import json

import pytest

from src.capec_parser import parse_capec_xml
from src.ingest import ingest_and_split_data
from src.mapping import baseline_direct_cwe_lookup


def test_invalid_json_and_empty_json_are_rejected(tmp_path):
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError):
        ingest_and_split_data(invalid, tmp_path / "db.sqlite")
    empty = tmp_path / "empty.json"
    empty.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        ingest_and_split_data(empty, tmp_path / "db.sqlite")


def test_missing_message_or_raw_cwe_is_rejected(tmp_path):
    path = tmp_path / "missing.json"
    record = {
        "tool_name": "Semgrep",
        "rule_id": "x",
        "file_path": "a.py",
        "line_number": 1,
        "ground_truth_capec": "CAPEC-1",
    }
    path.write_text(json.dumps([record]), encoding="utf-8")
    with pytest.raises(ValueError):
        ingest_and_split_data(path, tmp_path / "db.sqlite")


def test_unknown_cwe_is_safe(tmp_path):
    db_path = tmp_path / "db.sqlite"
    from src.database import init_db
    init_db(db_path)
    assert baseline_direct_cwe_lookup({"raw_cwe": "CWE-999999"}, db_path) == (None, 0.0)


def test_malformed_xml_is_rejected(tmp_path):
    path = tmp_path / "bad.xml"
    path.write_text("<Attack_Pattern_Catalog>", encoding="utf-8")
    with pytest.raises(ValueError):
        parse_capec_xml(path)
