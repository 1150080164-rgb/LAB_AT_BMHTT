"""CWE/CAPEC retrieval methods used by the DT080 experiments."""

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS, TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

try:
    from .config import DB_PATH
    from .database import get_db_connection, init_db
except ImportError:
    from config import DB_PATH
    from database import get_db_connection, init_db


_TOKEN_RE = re.compile(r"[a-z0-9_]+", re.IGNORECASE)
METHODS = (
    "M1_Direct_CWE",
    "M2_TFIDF_Only",
    "M3_BM25_Only",
    "M4_Hybrid_CWE_BM25",
    "M5_Hybrid_CWE_TFIDF",
)
STOP_WORDS = set(ENGLISH_STOP_WORDS)
_STOP_WORDS = STOP_WORDS


def normalize_cwe(value: Any) -> str | None:
    """Normalize CWE-89, 89, and similar forms to CWE-89."""

    if value is None or not str(value).strip():
        return None
    match = re.search(r"(?:CWE[-_: ]*)?(\d+)", str(value).upper())
    return f"CWE-{match.group(1)}" if match else None


def related_cwes(value: Any) -> set[str]:
    if value is None:
        return set()
    try:
        parsed = json.loads(str(value))
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, list):
        return {
            normalized for item in parsed
            if (normalized := normalize_cwe(item)) is not None
        }
    return {
        normalized for item in re.findall(r"CWE[-_: ]*\d+", str(value), re.IGNORECASE)
        if (normalized := normalize_cwe(item)) is not None
    }


def build_cwe_capec_index(
    corpus: pd.DataFrame,
) -> tuple[dict[str, list[str]], dict[str, list[int]]]:
    """Build stable CWE-to-CAPEC and CWE-to-row indexes in one corpus pass."""

    cwe_to_capecs: dict[str, list[str]] = {}
    cwe_to_indexes: dict[str, list[int]] = {}
    if "related_cwes" not in corpus or "capec_id" not in corpus:
        return cwe_to_capecs, cwe_to_indexes
    for index, row in enumerate(
        corpus[["capec_id", "related_cwes"]].itertuples(index=False, name=None)
    ):
        capec_id, related = row
        for cwe in sorted(related_cwes(related)):
            cwe_to_capecs.setdefault(cwe, []).append(str(capec_id))
            cwe_to_indexes.setdefault(cwe, []).append(index)
    return cwe_to_capecs, cwe_to_indexes


def _corpus_capec_ids(corpus: pd.DataFrame) -> list[str]:
    capec_ids = corpus.attrs.get("capec_ids")
    if isinstance(capec_ids, list) and len(capec_ids) == len(corpus):
        return capec_ids
    capec_ids = corpus["capec_id"].astype(str).tolist()
    corpus.attrs["capec_ids"] = capec_ids
    return capec_ids


def _corpus_cwe_indexes(
    corpus: pd.DataFrame,
) -> tuple[dict[str, list[str]], dict[str, list[int]]]:
    indexes = corpus.attrs.get("cwe_to_capecs"), corpus.attrs.get("cwe_to_indexes")
    if isinstance(indexes[0], dict) and isinstance(indexes[1], dict):
        return indexes[0], indexes[1]
    cwe_to_capecs, cwe_to_indexes = build_cwe_capec_index(corpus)
    corpus.attrs["cwe_to_capecs"] = cwe_to_capecs
    corpus.attrs["cwe_to_indexes"] = cwe_to_indexes
    corpus.attrs["capec_order"] = {
        str(capec_id): index
        for index, capec_id in enumerate(corpus["capec_id"].astype(str))
    } if "capec_id" in corpus else {}
    corpus.attrs["capec_ids"] = (
        corpus["capec_id"].astype(str).tolist()
        if "capec_id" in corpus else []
    )
    return cwe_to_capecs, cwe_to_indexes


def load_capec_corpus(
    db_path: str | Path = DB_PATH,
) -> tuple[pd.DataFrame, TfidfVectorizer, Any]:
    """Load CAPEC and fit the text vectorizer on this static reference corpus."""

    connection = get_db_connection(db_path)
    try:
        corpus = pd.read_sql_query(
            """SELECT capec_id, name, description, mitigations, related_cwes
               FROM capec_patterns ORDER BY capec_id""",
            connection,
        )
    except (sqlite3.Error, pd.errors.DatabaseError) as exc:
        raise RuntimeError(f"Unable to load CAPEC corpus: {exc}") from exc
    finally:
        connection.close()
    if corpus.empty:
        raise ValueError("CAPEC corpus is empty; load CAPEC patterns before mapping")
    for column in ("name", "description", "mitigations", "related_cwes"):
        corpus[column] = corpus[column].fillna("").astype(str)
    corpus["search_text"] = corpus["name"] + " " + corpus["description"]
    cwe_to_capecs, cwe_to_indexes = build_cwe_capec_index(corpus)
    corpus.attrs["cwe_to_capecs"] = cwe_to_capecs
    corpus.attrs["cwe_to_indexes"] = cwe_to_indexes
    corpus.attrs["capec_order"] = {
        str(capec_id): index
        for index, capec_id in enumerate(corpus["capec_id"].astype(str))
    }
    corpus.attrs["capec_ids"] = corpus["capec_id"].astype(str).tolist()
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=1,
        sublinear_tf=True,
        stop_words="english",
    )
    matrix = vectorizer.fit_transform(corpus["search_text"])
    return corpus, vectorizer, matrix


def _row_value(row: Any, field: str) -> Any:
    if isinstance(row, pd.Series):
        return row.get(field)
    if isinstance(row, sqlite3.Row):
        # sqlite3.Row membership checks values, so column checks use keys().
        return row[field] if field in row.keys() else None  # noqa: SIM118
    if isinstance(row, dict):
        return row.get(field)
    return getattr(row, field, None)


def _candidate_indexes(corpus: pd.DataFrame, cwe: str | None) -> list[int]:
    if cwe is None:
        return list(range(len(corpus)))
    cwes = {
        normalized
        for value in re.findall(r"CWE[-_: ]*\d+", str(cwe), re.IGNORECASE)
        if (normalized := normalize_cwe(value)) is not None
    }
    if not cwes:
        normalized = normalize_cwe(cwe)
        cwes = {normalized} if normalized else set()
    _, cwe_to_indexes = _corpus_cwe_indexes(corpus)
    indexes = sorted({
        index
        for cwe_id in cwes
        for index in cwe_to_indexes.get(cwe_id, [])
    })
    return indexes or list(range(len(corpus)))


def direct_cwe_candidates(value: Any, corpus: pd.DataFrame) -> list[str]:
    """Return all CAPECs linked to any supplied CWE, in stable catalog order."""

    cwes = {
        normalized
        for item in re.findall(r"CWE[-_: ]*\d+", str(value or ""), re.IGNORECASE)
        if (normalized := normalize_cwe(item)) is not None
    }
    if not cwes:
        normalized = normalize_cwe(value)
        cwes = {normalized} if normalized else set()
    cwe_to_capecs, _ = _corpus_cwe_indexes(corpus)
    candidates = {
        capec_id
        for cwe_id in cwes
        for capec_id in cwe_to_capecs.get(cwe_id, [])
    }
    order = corpus.attrs.get("capec_order", {})
    return sorted(candidates, key=lambda capec_id: order.get(capec_id, math.inf))


def rank_tfidf_candidates(
    message: str,
    corpus: pd.DataFrame,
    vectorizer: TfidfVectorizer,
    tfidf_matrix: Any,
    raw_cwe: Any = None,
) -> list[tuple[str, float]]:
    if not message.strip() or corpus.empty:
        return []
    indexes = _candidate_indexes(corpus, str(raw_cwe) if raw_cwe else None)
    query = vectorizer.transform([message])
    candidate_matrix = tfidf_matrix[indexes]
    if vectorizer.norm == "l2":
        scores = np.asarray(
            (query @ candidate_matrix.T).toarray()
        ).ravel()
    else:
        scores = cosine_similarity(query, candidate_matrix)[0]
    positions = np.asarray(indexes, dtype=np.intp)
    ranked = np.lexsort((positions, -scores))
    capec_ids = _corpus_capec_ids(corpus)
    return [
        (
            capec_ids[indexes[rank]],
            max(0.0, min(1.0, float(scores[rank]))),
        )
        for rank in ranked
    ]


def _rank_tfidf(
    message: str,
    corpus: pd.DataFrame,
    vectorizer: TfidfVectorizer,
    tfidf_matrix: Any,
    raw_cwe: Any = None,
) -> tuple[str | None, float]:
    ranked = rank_tfidf_candidates(
        message, corpus, vectorizer, tfidf_matrix, raw_cwe
    )
    return ranked[0] if ranked else (None, 0.0)


def tfidf_mapping(
    message: str,
    corpus: pd.DataFrame,
    vectorizer: TfidfVectorizer,
    tfidf_matrix: Any,
    raw_cwe: Any = None,
) -> tuple[str | None, float]:
    return _rank_tfidf(message, corpus, vectorizer, tfidf_matrix, raw_cwe)


def _remediation_for(capec_id: str | None, corpus: pd.DataFrame) -> str | None:
    if capec_id is None:
        return None
    matches = corpus.index[corpus["capec_id"] == capec_id]
    if len(matches) == 0:
        return None
    value = corpus.loc[matches[0], "mitigations"]
    return str(value) if str(value).strip() else None


def baseline_direct_cwe_lookup(
    finding: Any,
    db_path: str | Path = DB_PATH,
) -> tuple[str | None, float]:
    """M1: return the first CAPEC with a matching related CWE."""

    cwe = normalize_cwe(_row_value(finding, "raw_cwe"))
    if cwe is None:
        return None, 0.0
    connection = get_db_connection(db_path)
    try:
        rows = connection.execute(
            "SELECT capec_id, related_cwes FROM capec_patterns ORDER BY capec_id"
        ).fetchall()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Unable to perform CWE lookup: {exc}") from exc
    finally:
        connection.close()
    for row in rows:
        if cwe in related_cwes(row["related_cwes"]):
            return str(row["capec_id"]), 1.0
    return None, 0.0


def improved_tfidf_mapping(
    message: str | None,
    corpus: pd.DataFrame,
    vectorizer: TfidfVectorizer,
    tfidf_matrix: Any,
    raw_cwe: Any = None,
) -> tuple[str | None, float]:
    """Compatibility wrapper for CWE-filtered TF-IDF retrieval."""

    if message is None:
        return None, 0.0
    return _rank_tfidf(message, corpus, vectorizer, tfidf_matrix, raw_cwe)


@dataclass(frozen=True)
class BM25Index:
    """Small Okapi BM25 index over the CAPEC text corpus."""

    documents: tuple[Counter[str], ...]
    document_frequencies: Counter[str]
    lengths: tuple[int, ...]
    average_length: float
    k1: float = 1.5
    b: float = 0.75
    postings: dict[str, tuple[np.ndarray, np.ndarray]] | None = None
    inverse_document_frequencies: dict[str, float] | None = None
    document_norms: np.ndarray | None = None

    @classmethod
    def build(
        cls,
        documents: list[str],
        k1: float = 1.5,
        b: float = 0.75,
    ) -> BM25Index:
        tokenized = tuple(
            Counter(
                token for token in _TOKEN_RE.findall(text.lower())
                if token not in STOP_WORDS
            )
            for text in documents
        )
        frequencies: Counter[str] = Counter()
        postings_lists: dict[str, list[tuple[int, int]]] = {}
        for index, document in enumerate(tokenized):
            frequencies.update(document.keys())
            for term, frequency in document.items():
                postings_lists.setdefault(term, []).append((index, frequency))
        lengths = tuple(sum(document.values()) for document in tokenized)
        average_length = sum(lengths) / len(lengths) if lengths else 0.0
        total_documents = len(tokenized)
        idf = {
            term: math.log(
                1.0 + (total_documents - frequency + 0.5) / (frequency + 0.5)
            )
            for term, frequency in frequencies.items()
        }
        postings = {
            term: (
                np.asarray([item[0] for item in values], dtype=np.intp),
                np.asarray([item[1] for item in values], dtype=float),
            )
            for term, values in postings_lists.items()
        }
        lengths_array = np.asarray(lengths, dtype=float)
        document_norms = k1 * (
            1.0 - b + b * lengths_array / average_length
            if average_length
            else np.ones(len(lengths_array), dtype=float)
        )
        return cls(
            tokenized,
            frequencies,
            lengths,
            average_length,
            k1,
            b,
            postings,
            idf,
            document_norms,
        )

    def scores(self, query: str) -> np.ndarray:
        terms = Counter(
            term for term in _TOKEN_RE.findall(query.lower())
            if term not in STOP_WORDS
        )
        result = np.zeros(len(self.documents), dtype=float)
        if not terms or not self.documents:
            return result
        if (
            self.postings is None
            or self.inverse_document_frequencies is None
            or self.document_norms is None
        ):
            raise RuntimeError("BM25 index was not built with term postings")
        for term, query_frequency in terms.items():
            posting = self.postings.get(term)
            if posting is None:
                continue
            indexes, frequencies = posting
            denominator = frequencies + self.document_norms[indexes]
            result[indexes] += (
                query_frequency
                * self.inverse_document_frequencies[term]
                * frequencies
                * (self.k1 + 1.0)
                / denominator
            )
        return result


def _rank_bm25(
    message: str,
    corpus: pd.DataFrame,
    index: BM25Index,
    raw_cwe: Any = None,
) -> tuple[str | None, float]:
    ranked = rank_bm25_candidates(message, corpus, index, raw_cwe)
    return ranked[0] if ranked else (None, 0.0)


def rank_bm25_candidates(
    message: str,
    corpus: pd.DataFrame,
    index: BM25Index,
    raw_cwe: Any = None,
) -> list[tuple[str, float]]:
    if not message.strip() or corpus.empty:
        return []
    candidates = _candidate_indexes(
        corpus, str(raw_cwe) if raw_cwe else None
    )
    scores = index.scores(message)
    positions = np.asarray(candidates, dtype=np.intp)
    ranked = np.lexsort((positions, -scores[positions]))
    capec_ids = _corpus_capec_ids(corpus)
    return [
        (
            capec_ids[candidates[rank]],
            max(
                0.0,
                min(
                    1.0,
                    float(scores[candidates[rank]])
                    / (float(scores[candidates[rank]]) + 1.0),
                ),
            ),
        )
        for rank in ranked
    ]


def bm25_mapping(
    message: str,
    corpus: pd.DataFrame,
    index: BM25Index,
    raw_cwe: Any = None,
) -> tuple[str | None, float]:
    return _rank_bm25(message, corpus, index, raw_cwe)


def explain_tfidf_match(
    message: str,
    capec_id: str | None,
    corpus: pd.DataFrame,
    vectorizer: TfidfVectorizer,
) -> list[dict[str, float | str]]:
    """Return up to five shared n-grams ranked by TF-IDF weight product."""

    if capec_id is None or not message.strip():
        return []
    matches = corpus.index[corpus["capec_id"] == capec_id]
    if not len(matches):
        return []
    text = str(corpus.loc[matches[0], "search_text"])
    query_vector = vectorizer.transform([message]).tocsr()
    document_vector = vectorizer.transform([text]).tocsr()
    shared = set(query_vector.indices) & set(document_vector.indices)
    feature_names = vectorizer.get_feature_names_out()
    weighted_terms = [
        (
            str(feature_names[term_index]),
            float(query_vector[0, term_index] * document_vector[0, term_index]),
        )
        for term_index in shared
        if not (
            set(str(feature_names[term_index]).lower().split()) & STOP_WORDS
        )
    ]
    weighted_terms.sort(key=lambda item: (-item[1], item[0]))
    return [
        {"term": term, "weight": round(weight, 8)}
        for term, weight in weighted_terms[:5]
    ]


def route_decision(
    confidence: float,
    tau_star: float,
    has_prediction: bool = True,
) -> str:
    return (
        "AUTO_SUGGEST"
        if has_prediction and confidence >= tau_star
        else "PRIORITY_HUMAN_REVIEW"
    )


def run_all_mappings(
    db_path: str | Path = DB_PATH,
    tau_star: float = 0.0,
    tau_by_dataset: dict[str, dict[str, float]] | None = None,
) -> int:
    """Persist all five mapping methods and M5 explanations/routing."""

    init_db(db_path)
    corpus, vectorizer, tfidf_matrix = load_capec_corpus(db_path)
    bm25_index = BM25Index.build(corpus["search_text"].tolist())
    connection = get_db_connection(db_path)
    try:
        findings = connection.execute(
            """SELECT finding_id, raw_cwe, message, dataset_name
               FROM sast_findings
               WHERE dataset_name IN (
                   'MITRE_CWE_CAPEC', 'NIST_NVD_CVE',
                   'OWASP_BENCHMARK_PYTHON', 'REAL_SAST_SCANS'
               )
               ORDER BY finding_id"""
        ).fetchall()
        with connection:
            for finding in findings:
                now = datetime.now(UTC).isoformat()
                direct_candidates = direct_cwe_candidates(
                    finding["raw_cwe"], corpus
                )
                direct_capec = direct_candidates[0] if direct_candidates else None
                cwe_prediction = (
                    (
                        direct_capec,
                        1.0 / len(direct_candidates),
                    )
                    if direct_capec
                    else (None, 0.0)
                )
                predictions = {
                    "M1_Direct_CWE": cwe_prediction,
                    "M2_TFIDF_Only": _rank_tfidf(
                        finding["message"], corpus, vectorizer, tfidf_matrix
                    ),
                    "M3_BM25_Only": _rank_bm25(
                        finding["message"], corpus, bm25_index
                    ),
                    "M4_Hybrid_CWE_BM25": _rank_bm25(
                        finding["message"], corpus, bm25_index, finding["raw_cwe"]
                    ),
                    "M5_Hybrid_CWE_TFIDF": _rank_tfidf(
                        finding["message"], corpus, vectorizer, tfidf_matrix,
                        finding["raw_cwe"],
                    ),
                }
                for method_name, (capec_id, confidence) in predictions.items():
                    threshold = (
                        (tau_by_dataset or {})
                        .get(str(finding["dataset_name"]), {})
                        .get(method_name, tau_star)
                    )
                    explanation = (
                        explain_tfidf_match(
                            finding["message"], capec_id, corpus, vectorizer
                        )
                        if method_name == "M5_Hybrid_CWE_TFIDF"
                        else []
                    )
                    connection.execute(
                        """INSERT INTO mapping_results
                           (finding_id, method_name, mapped_capec_id,
                            confidence_score, remediation, updated_at,
                            explanation_terms, routing_decision, tau_star)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(finding_id, method_name) DO UPDATE SET
                               mapped_capec_id = excluded.mapped_capec_id,
                               confidence_score = excluded.confidence_score,
                               remediation = excluded.remediation,
                               updated_at = CASE
                                   WHEN mapping_results.analyst_status
                                        IN ('Approved', 'Corrected')
                                   THEN mapping_results.updated_at
                                   ELSE excluded.updated_at
                               END,
                               explanation_terms = excluded.explanation_terms,
                               routing_decision = excluded.routing_decision,
                               tau_star = excluded.tau_star""",
                        (
                            finding["finding_id"],
                            method_name,
                            capec_id,
                            confidence,
                            _remediation_for(capec_id, corpus),
                            now,
                            json.dumps(explanation, ensure_ascii=False),
                            route_decision(
                                confidence, threshold, capec_id is not None
                            ),
                            threshold,
                        ),
                    )
        return len(findings) * len(METHODS)
    except sqlite3.Error as exc:
        raise RuntimeError(f"Unable to persist mapping results: {exc}") from exc
    finally:
        connection.close()


if __name__ == "__main__":
    print(f"Persisted mapping results: {run_all_mappings()}")
