import json

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer

from src.database import get_db_connection, init_db
from src.mapping import (
    METHODS,
    BM25Index,
    baseline_direct_cwe_lookup,
    bm25_mapping,
    direct_cwe_candidates,
    explain_tfidf_match,
    improved_tfidf_mapping,
    load_capec_corpus,
    run_all_mappings,
)


def test_baseline_and_hybrid_mapping_scores_are_bounded(tmp_path):
    db_path = tmp_path / "mapping.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.executemany(
        "INSERT INTO capec_patterns VALUES (?, ?, ?, ?, ?)",
        [
            ("CAPEC-1", "SQL Injection", "unsafe query input", "", '["CWE-89"]'),
            ("CAPEC-2", "Cross Site Scripting", "untrusted HTML output", "", '["CWE-79"]'),
        ],
    )
    connection.commit()
    connection.close()
    finding = {"raw_cwe": "89", "message": "unsafe query input"}
    assert baseline_direct_cwe_lookup(finding, db_path) == ("CAPEC-1", 1.0)
    corpus, vectorizer, matrix = load_capec_corpus(db_path)
    mapped, score = improved_tfidf_mapping(
        finding["message"], corpus, vectorizer, matrix, finding["raw_cwe"]
    )
    assert mapped == "CAPEC-1"
    assert 0.0 <= score <= 1.0


def test_direct_cwe_candidates_use_complete_cached_index(tmp_path, monkeypatch):
    db_path = tmp_path / "mapping.db"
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

    corpus, _, _ = load_capec_corpus(db_path)
    monkeypatch.setattr(
        corpus,
        "iterrows",
        lambda: (_ for _ in ()).throw(AssertionError("iterrows should not be used")),
    )
    assert direct_cwe_candidates("CWE-89", corpus) == [
        "CAPEC-1", "CAPEC-2", "CAPEC-3", "CAPEC-4"
    ]


def test_hybrid_without_cwe_uses_full_corpus():
    corpus = pd.DataFrame(
        {"capec_id": ["CAPEC-1"], "name": ["SQL"], "description": ["unsafe query"]}
    )
    vectorizer = TfidfVectorizer(ngram_range=(1, 2))
    matrix = vectorizer.fit_transform(corpus["name"] + " " + corpus["description"])
    mapped, score = improved_tfidf_mapping("unsafe query", corpus, vectorizer, matrix)
    assert mapped == "CAPEC-1"
    assert 0.0 <= score <= 1.0


def test_bm25_and_tfidf_explanations_return_ranked_matches():
    corpus = pd.DataFrame(
        {
            "capec_id": ["CAPEC-1", "CAPEC-2"],
            "name": ["SQL injection", "Cross-site scripting"],
            "description": [
                "unsafe database query with user input",
                "untrusted HTML output in browser",
            ],
        }
    )
    corpus["search_text"] = corpus["name"] + " " + corpus["description"]
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)
    vectorizer.fit(corpus["search_text"])

    bm25 = BM25Index.build(corpus["search_text"].tolist())
    mapped, confidence = bm25_mapping(
        "user input in unsafe database query", corpus, bm25
    )
    assert mapped == "CAPEC-1"
    assert 0.0 < confidence <= 1.0

    terms = explain_tfidf_match(
        "user input in unsafe database query",
        "CAPEC-1",
        corpus,
        vectorizer,
    )
    assert 1 <= len(terms) <= 5
    assert all({"term", "weight"} <= set(item) for item in terms)
    assert terms[0]["weight"] >= terms[-1]["weight"]
    assert not any(
        {"the", "and", "of", "to", "in"} & set(item["term"].lower().split())
        for item in terms
    )


def test_all_five_methods_persist_routing_and_explanation_fields(tmp_path):
    db_path = tmp_path / "mapping.db"
    init_db(db_path)
    connection = get_db_connection(db_path)
    connection.executemany(
        "INSERT INTO capec_patterns VALUES (?, ?, ?, ?, ?)",
        [
            ("CAPEC-1", "SQL Injection", "unsafe query from user input", "Use parameterized queries", '["CWE-89"]'),
            ("CAPEC-2", "Cross Site Scripting", "untrusted HTML browser output", "Encode HTML output", '["CWE-79"]'),
        ],
    )
    connection.execute(
        """INSERT INTO sast_findings
           (tool_name, rule_id, file_path, line_number, raw_cwe, message,
            ground_truth_capec, split_type, dataset_name)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("Semgrep", "sql", "app.py", 1, "CWE-89", "unsafe query from user input",
         "CAPEC-1", "inference", "REAL_SAST_SCANS"),
    )
    connection.commit()
    connection.close()

    assert run_all_mappings(db_path, tau_star=0.99) == len(METHODS)
    connection = get_db_connection(db_path)
    try:
        rows = connection.execute(
            """SELECT method_name, explanation_terms, routing_decision
               FROM mapping_results ORDER BY method_name"""
        ).fetchall()
        assert {row["method_name"] for row in rows} == set(METHODS)
        m5 = next(row for row in rows if row["method_name"] == "M5_Hybrid_CWE_TFIDF")
        assert m5["routing_decision"] in {"AUTO_SUGGEST", "PRIORITY_HUMAN_REVIEW"}
        assert isinstance(json.loads(m5["explanation_terms"]), list)
    finally:
        connection.close()
