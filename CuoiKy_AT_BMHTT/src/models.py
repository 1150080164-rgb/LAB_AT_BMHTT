"""Pairwise finding-to-CAPEC feature extraction and five benchmark models."""

from __future__ import annotations

import json
import random
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.preprocessing import StandardScaler

try:
    from .database import get_db_connection
except ImportError:
    from database import get_db_connection


FEATURE_NAMES = [
    "word_tfidf_cos",
    "char_tfidf_cos",
    "bm25_norm",
    "lexical_jaccard",
    "cwe_prior_score",
]
STOP_WORDS = "english"
TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_+#.-]*")


@dataclass
class FeatureBundle:
    word_vectorizer: TfidfVectorizer
    word_corpus_matrix: object
    char_vectorizer: TfidfVectorizer
    char_corpus_matrix: object
    corpus: pd.DataFrame
    document_lengths: np.ndarray
    average_length: float
    document_frequencies: dict[str, int]


def load_corpus(db_path: str | Path) -> pd.DataFrame:
    connection = get_db_connection(db_path)
    try:
        corpus = pd.read_sql_query(
            """SELECT capec_id, name, description, mitigations, related_cwes
               FROM capec_patterns ORDER BY capec_id""",
            connection,
        )
    finally:
        connection.close()
    for column in ("name", "description", "mitigations", "related_cwes"):
        corpus[column] = corpus[column].fillna("").astype(str)
    corpus["search_text"] = (
        corpus["name"] + " " + corpus["description"] + " " + corpus["mitigations"]
    )
    return corpus


def fit_feature_bundle(train_texts: Iterable[str], corpus: pd.DataFrame) -> FeatureBundle:
    train_texts = list(train_texts)
    word_vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        sublinear_tf=True,
        stop_words=STOP_WORDS,
    )
    word_vectorizer.fit(list(train_texts) + corpus["search_text"].tolist())
    word_corpus_matrix = word_vectorizer.transform(corpus["search_text"])

    char_vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        sublinear_tf=True,
    )
    char_vectorizer.fit(list(train_texts) + corpus["search_text"].tolist())
    char_corpus_matrix = char_vectorizer.transform(corpus["search_text"])

    tokenized = []
    df: dict[str, int] = {}
    for text in corpus["search_text"]:
        tokens = {
            token.lower()
            for token in TOKEN_RE.findall(text)
            if token.lower() not in {
                "and", "the", "in", "to", "of", "a", "an", "for", "with", "is"
            }
        }
        tokenized.append(tokens)
        for token in tokens:
            df[token] = df.get(token, 0) + 1
    lengths = np.array([len(tokens) for tokens in tokenized], dtype=float)
    return FeatureBundle(
        word_vectorizer,
        word_corpus_matrix,
        char_vectorizer,
        char_corpus_matrix,
        corpus,
        lengths,
        float(lengths.mean()) if len(lengths) else 1.0,
        df,
    )


def normalize_cwe(value: str | None) -> str | None:
    if not value:
        return None
    match = re.search(r"CWE[- ](\d+)", str(value), re.IGNORECASE)
    return f"CWE-{match.group(1)}" if match else None


def related_cwes(value: str) -> set[str]:
    try:
        items = json.loads(value or "[]")
        return {normalize_cwe(str(item)) for item in items if normalize_cwe(str(item))}
    except json.JSONDecodeError:
        return set()


def bm25_norm(query: str, corpus_text: str, bundle: FeatureBundle) -> float:
    query_tokens = [
        token.lower()
        for token in TOKEN_RE.findall(query)
        if token.lower() not in {
            "and", "the", "in", "to", "of", "a", "an", "for", "with", "is"
        }
    ]
    doc_tokens = [
        token.lower()
        for token in TOKEN_RE.findall(corpus_text)
        if token.lower() not in {
            "and", "the", "in", "to", "of", "a", "an", "for", "with", "is"
        }
    ]
    counter = {token: doc_tokens.count(token) for token in set(doc_tokens)}
    length = len(doc_tokens)
    total = len(bundle.corpus)
    score = 0.0
    for term in set(query_tokens):
        frequency = counter.get(term, 0)
        if not frequency:
            continue
        df = bundle.document_frequencies.get(term, 0)
        idf = np.log(1 + (total - df + 0.5) / (df + 0.5))
        denominator = frequency + 1.5 * (
            1 - 0.75 + 0.75 * length / (bundle.average_length or 1.0)
        )
        score += idf * frequency * 2.5 / denominator
    return float(score / (score + 1.0))


def extract_pair_features(
    finding_text: str,
    capec_text: str,
    raw_cwe: str | None,
    candidate_related_cwes: set[str],
    bundle: FeatureBundle,
    capec_row: int,
) -> np.ndarray:
    query = bundle.word_vectorizer.transform([finding_text])
    word_cos = float(cosine_similarity(
        query, bundle.word_corpus_matrix[[capec_row]]
    )[0, 0])
    char_query = bundle.char_vectorizer.transform([finding_text])
    char_cos = float(cosine_similarity(
        char_query, bundle.char_corpus_matrix[[capec_row]]
    )[0, 0])

    def tokens(text: str) -> set[str]:
        return {
            token.lower()
            for token in TOKEN_RE.findall(text)
            if token.lower() not in {
                "and", "the", "in", "to", "of", "a", "an", "for", "with", "is"
            }
        }

    left = tokens(finding_text)
    right = tokens(capec_text)
    jaccard = len(left & right) / len(left | right) if left | right else 0.0
    cwe = normalize_cwe(raw_cwe)
    cwe_prior = 1.0 if cwe is not None and cwe in candidate_related_cwes else 0.0
    bm25 = bm25_norm(finding_text, capec_text, bundle)
    return np.array([word_cos, char_cos, bm25, jaccard, cwe_prior], dtype=float)


def infer_cwe_for_sast(record: dict[str, object]) -> str | None:
    if record.get("raw_cwe"):
        return normalize_cwe(str(record["raw_cwe"]))
    mapping = {
        "B201": "CWE-78", "B102": "CWE-78", "B301": "CWE-502",
        "B303": "CWE-327", "B304": "CWE-327", "B305": "CWE-327",
        "B324": "CWE-327", "B501": "CWE-295", "B506": "CWE-501",
        "B602": "CWE-78", "B608": "CWE-89", "B609": "CWE-78",
        "S602": "CWE-78", "S603": "CWE-78", "S607": "CWE-78",
        "S608": "CWE-89", "S609": "CWE-78",
        "S301": "CWE-502", "S302": "CWE-327", "S324": "CWE-327",
        "S106": "CWE-798", "S105": "CWE-798", "S104": "CWE-798",
    }
    rule = str(record.get("rule_id", ""))
    return mapping.get(rule)


def build_pairwise_rows(
    records: pd.DataFrame,
    corpus: pd.DataFrame,
    bundle: FeatureBundle,
    seed: int,
    mask_cwe_probability: float = 0.40,
) -> tuple[np.ndarray, np.ndarray, list[dict[str, object]], list[str]]:
    rng = random.Random(seed)
    capec_ids = corpus["capec_id"].tolist()
    X = []
    y = []
    finding_group_names = []
    rows_meta = []
    for row_index, record in records.iterrows():
        raw_cwe = infer_cwe_for_sast(record.to_dict())
        if rng.random() < mask_cwe_probability:
            raw_cwe = None
        truth_values = [
            value for value in str(record["ground_truth_capec"]).split("|") if value
        ]
        truth_values = truth_values[:3]
        if not truth_values:
            continue
        positive_indexes = [
            capec_ids.index(value) for value in truth_values if value in capec_ids
        ]
        negative_candidates = [
            index for index, capec_id in enumerate(capec_ids)
            if capec_id not in truth_values
        ]
        if not negative_candidates:
            continue
        word_scores = cosine_similarity(
            bundle.word_vectorizer.transform([str(record["message"])]),
            bundle.word_corpus_matrix[negative_candidates],
        )[0]
        ranked = np.argsort(word_scores)[::-1]
        hard_count = min(len(positive_indexes) * 3, len(negative_candidates))
        hard_indexes = [
            negative_candidates[int(position)]
            for position in ranked[:hard_count // 2]
        ]
        random_pool = [
            index for index in negative_candidates if index not in hard_indexes
        ]
        random_indexes = rng.sample(
            random_pool,
            k=min(hard_count - len(hard_indexes), len(random_pool)),
        )
        for capec_index in positive_indexes:
            capec_row = corpus.iloc[capec_index]
            X.append(extract_pair_features(
                str(record["message"]), str(capec_row["search_text"]),
                raw_cwe, related_cwes(str(capec_row["related_cwes"])),
                bundle, capec_index,
            ))
            y.append(1)
            finding_group_names.append(str(record["finding_id_text"]))
            rows_meta.append({
                "finding": record.to_dict(),
                "capec_index": capec_index,
                "capec_id": str(corpus.iloc[capec_index]["capec_id"]),
            })
        for capec_index in hard_indexes + random_indexes:
            capec_row = corpus.iloc[capec_index]
            X.append(extract_pair_features(
                str(record["message"]), str(capec_row["search_text"]),
                raw_cwe, related_cwes(str(capec_row["related_cwes"])),
                bundle, capec_index,
            ))
            y.append(0)
            finding_group_names.append(str(record["finding_id_text"]))
            rows_meta.append({
                "finding": record.to_dict(),
                "capec_index": capec_index,
                "capec_id": str(corpus.iloc[capec_index]["capec_id"]),
            })

    if not X:
        raise ValueError("Pairwise dataset is empty")
    return (
        np.asarray(X, dtype=float),
        np.asarray(y, dtype=int),
        rows_meta,
        finding_group_names,
    )


def train_benchmark_models(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_test: np.ndarray,
    seed: int,
) -> dict[str, np.ndarray]:
    """Train RF and hybrid LR plus expose direct TF-IDF/BM25 baselines."""

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    logistic = LogisticRegression(
        C=1.0,
        l1_ratio=0.0,
        solver="lbfgs",
        max_iter=2000,
        random_state=seed,
    )
    logistic.fit(X_train_scaled, y_train)

    forest = RandomForestClassifier(
        n_estimators=300,
        class_weight="balanced",
        random_state=seed,
        n_jobs=-1,
    )
    forest.fit(X_train, y_train)

    direct = X_test[:, 4]
    tfidf = X_test[:, 0]
    bm25 = X_test[:, 2]
    return {
        "B1_Direct_CWE": direct,
        "B2_TFIDF_Cosine": tfidf,
        "B3_Okapi_BM25": bm25,
        "B4_RandomForest": forest.predict_proba(X_test)[:, 1],
        "M5_Proposed_Hybrid_LR": logistic.predict_proba(X_test_scaled)[:, 1],
    }
