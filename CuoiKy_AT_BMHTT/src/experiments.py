"""Finding-level retrieval evaluation for labeled DT080 datasets."""

from __future__ import annotations

import json
import math
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import binomtest
from sklearn.metrics import f1_score

try:
    from .config import (
        BOOTSTRAP_RESAMPLES,
        BOOTSTRAP_SEED,
        DB_PATH,
        EXPERIMENT_SEEDS,
        MAX_REVIEW_RATE,
        MIN_REVIEW_RATE,
        RESULTS_DIR,
    )
    from .database import get_db_connection
    from .ingest import group_split_records
    from .mapping import (
        METHODS,
        BM25Index,
        direct_cwe_candidates,
        explain_tfidf_match,
        load_capec_corpus,
        rank_bm25_candidates,
        rank_tfidf_candidates,
    )
except ImportError:
    from config import (
        BOOTSTRAP_RESAMPLES,
        BOOTSTRAP_SEED,
        DB_PATH,
        EXPERIMENT_SEEDS,
        MAX_REVIEW_RATE,
        MIN_REVIEW_RATE,
        RESULTS_DIR,
    )
    from database import get_db_connection
    from ingest import group_split_records
    from mapping import (
        METHODS,
        BM25Index,
        direct_cwe_candidates,
        explain_tfidf_match,
        load_capec_corpus,
        rank_bm25_candidates,
        rank_tfidf_candidates,
    )


LABELED_DATASETS = (
    "MITRE_CWE_CAPEC",
    "NIST_NVD_CVE",
    "OWASP_BENCHMARK_PYTHON",
)
MAPPING_METHODS = tuple(METHODS)
BOOTSTRAP_METRICS = (
    "top1_accuracy", "coverage", "auto_accept_rate", "selective_accuracy"
)


def _read_dataset(db_path: str | Path, dataset_name: str) -> pd.DataFrame:
    connection = get_db_connection(db_path)
    try:
        return pd.read_sql_query(
            """SELECT finding_id, tool_name, rule_id, file_path, line_number,
                      raw_cwe, message, ground_truth_capec, split_type,
                      dataset_name, finding_id_text, project_name,
                      canonical_issue_key, ground_truth_source
               FROM sast_findings
               WHERE dataset_name = ?
               ORDER BY finding_id""",
            connection,
            params=(dataset_name,),
        )
    finally:
        connection.close()


def _truth_set(value: Any) -> set[str]:
    return {
        item.strip()
        for item in str(value or "").split("|")
        if item.strip().startswith("CAPEC-")
    }


def _rank(
    method: str,
    record: dict[str, Any],
    corpus: pd.DataFrame,
    vectorizer: Any,
    tfidf_matrix: Any,
    bm25_index: BM25Index,
) -> list[tuple[str, float]]:
    message = str(record.get("message") or "")
    raw_cwe = record.get("raw_cwe")
    if method == "M1_Direct_CWE":
        candidates = direct_cwe_candidates(raw_cwe, corpus)
        if len(candidates) <= 1:
            return [(capec_id, 1.0) for capec_id in candidates]
        confidence = 1.0 / len(candidates)
        return [(capec_id, confidence) for capec_id in candidates]
    if method == "M2_TFIDF_Only":
        return rank_tfidf_candidates(
            message, corpus, vectorizer, tfidf_matrix
        )
    if method == "M3_BM25_Only":
        return rank_bm25_candidates(message, corpus, bm25_index)
    if method == "M4_Hybrid_CWE_BM25":
        return rank_bm25_candidates(
            message, corpus, bm25_index, raw_cwe=raw_cwe
        )
    if method == "M5_Hybrid_CWE_TFIDF":
        return rank_tfidf_candidates(
            message, corpus, vectorizer, tfidf_matrix, raw_cwe=raw_cwe
        )
    raise ValueError(f"Unknown mapping method: {method}")


def _prediction_rows(
    records: list[dict[str, Any]],
    method: str,
    corpus: pd.DataFrame,
    vectorizer: Any,
    tfidf_matrix: Any,
    bm25_index: BM25Index,
) -> list[dict[str, Any]]:
    predictions = []
    if records:
        _rank(method, records[0], corpus, vectorizer, tfidf_matrix, bm25_index)
    for record in records:
        started = time.perf_counter()
        ranked = _rank(
            method, record, corpus, vectorizer, tfidf_matrix, bm25_index
        )
        latency_ms = (time.perf_counter() - started) * 1000.0
        truth = _truth_set(record.get("ground_truth_capec"))
        ranked_ids = [item[0] for item in ranked]
        first_hit_rank = next(
            (index for index, value in enumerate(ranked_ids, start=1) if value in truth),
            None,
        )
        predictions.append({
            "finding_id": int(record["finding_id"]),
            "finding_id_text": str(record.get("finding_id_text") or record["finding_id"]),
            "project_name": str(record.get("project_name") or ""),
            "tool_name": str(record.get("tool_name") or ""),
            "rule_id": str(record.get("rule_id") or ""),
            "raw_cwe": str(record.get("raw_cwe") or ""),
            "message": str(record.get("message") or ""),
            "ground_truth_capec": "|".join(sorted(truth)),
            "ground_truth_source": str(record.get("ground_truth_source") or ""),
            "method_name": method,
            "mapped_capec_id": ranked_ids[0] if ranked_ids else "",
            "confidence_score": float(ranked[0][1]) if ranked else 0.0,
            "top5_capec_ids": "|".join(ranked_ids[:5]),
            "is_correct": bool(ranked_ids and ranked_ids[0] in truth),
            "first_hit_rank": first_hit_rank,
            "latency_ms_per_finding": latency_ms,
            "stress_cwe_hidden": bool(record.get("_stress_cwe_hidden", False)),
        })
    return predictions


def _metrics(
    predictions: list[dict[str, Any]],
    tau: float,
    capec_ids: list[str],
) -> dict[str, float | int]:
    total = len(predictions)
    if total == 0:
        return {
            "finding_count": 0, "labeled_finding_count": 0,
            "top1_accuracy": 0.0, "top3_accuracy": 0.0,
            "top5_accuracy": 0.0, "recall_at_1": 0.0,
            "recall_at_3": 0.0, "recall_at_5": 0.0,
            "mrr": 0.0, "ndcg_at_5": 0.0, "macro_f1": 0.0,
            "coverage": 0.0, "auto_accept_rate": 0.0,
            "selective_accuracy": 0.0, "review_rate": 1.0,
            "latency_ms_per_finding": 0.0,
        }

    labeled = [row for row in predictions if row["ground_truth_capec"]]
    accepted = [
        row for row in predictions
        if row["mapped_capec_id"] and row["confidence_score"] >= tau
    ]
    top1_hits = sum(bool(row["is_correct"]) for row in labeled)
    top3_hits = sum(
        bool(_truth_set(row["ground_truth_capec"]) & set(row["top5_capec_ids"].split("|")[:3]))
        for row in labeled
    )
    top5_hits = sum(
        bool(_truth_set(row["ground_truth_capec"]) & set(row["top5_capec_ids"].split("|")))
        for row in labeled
    )
    reciprocal_ranks = [
        1.0 / int(row["first_hit_rank"])
        if row["first_hit_rank"] else 0.0
        for row in labeled
    ]
    recall_at = {cutoff: [] for cutoff in (1, 3, 5)}
    ndcg_at_5 = []
    for row in labeled:
        truth = _truth_set(row["ground_truth_capec"])
        ranked = [
            item for item in row["top5_capec_ids"].split("|") if item
        ]
        for cutoff, values in recall_at.items():
            hits = truth.intersection(ranked[:cutoff])
            values.append(len(hits) / len(truth) if truth else 0.0)
        relevance = [1 if item in truth else 0 for item in ranked[:5]]
        dcg = sum(
            relevant / math.log2(rank + 1)
            for rank, relevant in enumerate(relevance, start=1)
        )
        ideal_count = min(len(truth), 5)
        ideal_dcg = sum(
            1.0 / math.log2(rank + 1)
            for rank in range(1, ideal_count + 1)
        )
        ndcg_at_5.append(dcg / ideal_dcg if ideal_dcg else 0.0)

    labels = sorted(
        set(capec_ids)
        & (
            {item for row in labeled for item in _truth_set(row["ground_truth_capec"])}
            | {str(row["mapped_capec_id"]) for row in labeled if row["mapped_capec_id"]}
        )
    )
    truth_matrix = np.zeros((len(labeled), len(labels)), dtype=int)
    prediction_matrix = np.zeros_like(truth_matrix)
    label_indexes = {label: index for index, label in enumerate(labels)}
    for row_index, row in enumerate(labeled):
        for label in _truth_set(row["ground_truth_capec"]):
            if label in label_indexes:
                truth_matrix[row_index, label_indexes[label]] = 1
        predicted = str(row["mapped_capec_id"])
        if predicted in label_indexes:
            prediction_matrix[row_index, label_indexes[predicted]] = 1
    macro_f1 = (
        float(f1_score(truth_matrix, prediction_matrix, average="macro", zero_division=0))
        if labels and labeled else 0.0
    )
    correct_accepted = sum(bool(row["is_correct"]) for row in accepted)
    return {
        "finding_count": total,
        "labeled_finding_count": len(labeled),
        "top1_accuracy": top1_hits / len(labeled) if labeled else 0.0,
        "top3_accuracy": top3_hits / len(labeled) if labeled else 0.0,
        "top5_accuracy": top5_hits / len(labeled) if labeled else 0.0,
        "recall_at_1": float(np.mean(recall_at[1])) if recall_at[1] else 0.0,
        "recall_at_3": float(np.mean(recall_at[3])) if recall_at[3] else 0.0,
        "recall_at_5": float(np.mean(recall_at[5])) if recall_at[5] else 0.0,
        "mrr": float(np.mean(reciprocal_ranks)) if reciprocal_ranks else 0.0,
        "ndcg_at_5": float(np.mean(ndcg_at_5)) if ndcg_at_5 else 0.0,
        "macro_f1": macro_f1,
        "coverage": sum(bool(row["mapped_capec_id"]) for row in predictions) / total,
        "auto_accept_rate": len(accepted) / total,
        "selective_accuracy": (
            correct_accepted / len(accepted) if accepted else 0.0
        ),
        "review_rate": (total - len(accepted)) / total,
        "latency_ms_per_finding": float(np.mean(
            [row["latency_ms_per_finding"] for row in predictions]
        )),
    }


def _select_threshold(
    predictions: list[dict[str, Any]],
    min_review_rate: float = MIN_REVIEW_RATE,
    max_review_rate: float = MAX_REVIEW_RATE,
) -> tuple[float, list[dict[str, Any]]]:
    if not predictions:
        return 1.0, []
    scores = sorted({
        float(row["confidence_score"])
        for row in predictions if row["mapped_capec_id"]
    })
    candidates = {0.0, 1.0}
    for score in scores:
        candidates.add(score)
        candidates.add(float(np.nextafter(score, math.inf)))

    sweep = []
    for tau in sorted(candidates):
        accepted = [
            row for row in predictions
            if row["mapped_capec_id"] and row["confidence_score"] >= tau
        ]
        review_rate = 1.0 - len(accepted) / len(predictions)
        selective_accuracy = (
            sum(bool(row["is_correct"]) for row in accepted) / len(accepted)
            if accepted else 0.0
        )
        feasible = min_review_rate <= review_rate <= max_review_rate
        sweep.append({
            "tau": tau,
            "selective_accuracy": selective_accuracy,
            "auto_accept_rate": len(accepted) / len(predictions),
            "review_rate": review_rate,
            "constraint_feasible": feasible,
            "objective": selective_accuracy,
        })
    feasible_rows = [row for row in sweep if row["constraint_feasible"]]
    pool = feasible_rows or sweep
    selected = max(
        pool,
        key=lambda row: (
            row["selective_accuracy"],
            -abs(float(row["review_rate"]) - (min_review_rate + max_review_rate) / 2),
            -float(row["tau"]),
        ),
    )
    for row in sweep:
        row["selected_tau"] = row["tau"] == selected["tau"]
    return float(selected["tau"]), sweep


def _bootstrap_ci(
    predictions: list[dict[str, Any]],
    tau: float,
    capec_ids: list[str],
    seed: int,
) -> dict[str, float]:
    if not predictions:
        return {
            "top1_ci_low": 0.0, "top1_ci_high": 0.0,
            "coverage_ci_low": 0.0, "coverage_ci_high": 0.0,
        }
    rng = np.random.default_rng(seed)
    estimates = {name: [] for name in BOOTSTRAP_METRICS}
    count = len(predictions)
    for _ in range(BOOTSTRAP_RESAMPLES):
        sampled = rng.integers(0, count, size=count)
        rows = [predictions[int(index)] for index in sampled]
        labeled = [row for row in rows if row["ground_truth_capec"]]
        accepted = [
            row for row in rows
            if row["mapped_capec_id"] and row["confidence_score"] >= tau
        ]
        estimates["top1_accuracy"].append(
            sum(bool(row["is_correct"]) for row in labeled) / len(labeled)
            if labeled else 0.0
        )
        estimates["coverage"].append(
            sum(bool(row["mapped_capec_id"]) for row in rows) / count
        )
        estimates["auto_accept_rate"].append(len(accepted) / count)
        estimates["selective_accuracy"].append(
            sum(bool(row["is_correct"]) for row in accepted) / len(accepted)
            if accepted else 0.0
        )
    result = {}
    for name, values in estimates.items():
        low, high = np.percentile(values, [2.5, 97.5])
        result[f"{name}_ci_low"] = float(low)
        result[f"{name}_ci_high"] = float(high)
    return result


def _missing_cwe_masks(
    records: list[dict[str, Any]],
    seed: int,
) -> list[tuple[float, list[dict[str, Any]]]]:
    eligible = [
        index for index, row in enumerate(records)
        if str(row.get("raw_cwe") or "").strip()
    ]
    scenarios = []
    for rate in (0.30, 0.50):
        rng = np.random.default_rng(seed + int(rate * 100))
        count = round(len(eligible) * rate)
        hidden = set(rng.permutation(eligible)[:count].tolist())
        masked = []
        for index, record in enumerate(records):
            copied = dict(record)
            copied["_stress_cwe_hidden"] = index in hidden
            if index in hidden:
                copied["raw_cwe"] = ""
            masked.append(copied)
        scenarios.append((rate, masked))
    return scenarios


def _missing_cwe_stress_rows(
    predictions: list[dict[str, Any]],
    dataset_name: str,
    method: str,
    seed: int,
    mask_rate: float,
    tau: float,
    capec_ids: list[str],
) -> list[dict[str, Any]]:
    output = []
    cohorts = {
        "hidden_cwe": [
            row for row in predictions if row["stress_cwe_hidden"]
        ],
        "unhidden_cwe": [
            row for row in predictions if not row["stress_cwe_hidden"]
        ],
        "overall": predictions,
    }
    for cohort, rows in cohorts.items():
        metrics = _metrics(rows, tau, capec_ids)
        output.append({
            "dataset_name": dataset_name,
            "seed": seed,
            "mask_rate": mask_rate,
            "method_name": method,
            "cohort": cohort,
            "tau_star_frozen_from_validation": tau,
            **metrics,
        })
    return output


def _mcnemar_exact(
    proposed_correct: list[bool],
    baseline_correct: list[bool],
) -> dict[str, int | float]:
    if len(proposed_correct) != len(baseline_correct):
        raise ValueError("Paired prediction lists must have equal lengths")
    only_baseline = sum(
        baseline and not proposed
        for proposed, baseline in zip(proposed_correct, baseline_correct)
    )
    only_proposed = sum(
        proposed and not baseline
        for proposed, baseline in zip(proposed_correct, baseline_correct)
    )
    discordant = only_baseline + only_proposed
    p_value = (
        float(binomtest(min(only_baseline, only_proposed), discordant, 0.5).pvalue)
        if discordant else 1.0
    )
    return {
        "only_m5_correct": only_proposed,
        "only_baseline_correct": only_baseline,
        "discordant_count": discordant,
        "exact_two_sided_p_value": p_value,
    }


def _seed_split(
    frame: pd.DataFrame,
    seed: int,
) -> dict[str, list[dict[str, Any]]]:
    records = frame.to_dict(orient="records")
    return group_split_records(records, seed=seed)


def run_real_experiment(
    db_path: str | Path = DB_PATH,
    seeds: list[int] | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Evaluate five retrieval methods on labeled findings only."""

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    selected_seeds = list(seeds or EXPERIMENT_SEEDS)
    corpus, vectorizer, tfidf_matrix = load_capec_corpus(db_path)
    bm25_index = BM25Index.build(corpus["search_text"].tolist())
    capec_ids = corpus["capec_id"].astype(str).tolist()
    benchmark_rows: list[dict[str, Any]] = []
    threshold_rows: list[dict[str, Any]] = []
    prediction_rows: list[dict[str, Any]] = []
    missing_cwe_rows: list[dict[str, Any]] = []
    mcnemar_output: dict[str, Any] = {}
    tau_by_dataset: dict[str, dict[str, float]] = {}
    error_cases: list[dict[str, Any]] = []

    for dataset_name in LABELED_DATASETS:
        frame = _read_dataset(db_path, dataset_name)
        if frame.empty:
            raise ValueError(f"Labeled dataset is empty: {dataset_name}")
        if frame["ground_truth_capec"].fillna("").astype(str).str.strip().eq("").any():
            raise ValueError(f"Unlabeled findings found in benchmark {dataset_name}")
        dataset_mcnemar: dict[str, Any] = {}
        dataset_threshold_values = {
            method: [] for method in MAPPING_METHODS
        }

        for seed in selected_seeds:
            splits = _seed_split(frame, seed)
            validation = splits["val"]
            test = splits["test"]
            if not validation or not test:
                raise ValueError(
                    f"Seed {seed} produced an empty validation/test split "
                    f"for {dataset_name}"
                )
            seed_predictions: dict[str, list[dict[str, Any]]] = {}
            stress_masks = _missing_cwe_masks(test, seed)
            for method in MAPPING_METHODS:
                val_predictions = _prediction_rows(
                    validation, method, corpus, vectorizer, tfidf_matrix, bm25_index
                )
                tau, sweep = _select_threshold(val_predictions)
                for item in sweep:
                    threshold_rows.append({
                        "dataset_name": dataset_name,
                        "seed": seed,
                        "method_name": method,
                        **item,
                    })
                dataset_threshold_values[method].append(tau)

                test_predictions = _prediction_rows(
                    test, method, corpus, vectorizer, tfidf_matrix, bm25_index
                )
                metrics = _metrics(test_predictions, tau, capec_ids)
                confidence_intervals = _bootstrap_ci(
                    test_predictions,
                    tau,
                    capec_ids,
                    BOOTSTRAP_SEED + seed,
                )
                row = {
                    "record_type": "seed",
                    "dataset_name": dataset_name,
                    "seed": seed,
                    "method_name": method,
                    "tau_star": tau,
                    "threshold_source": "validation_only",
                    "review_rate_constraint_met": any(
                        entry["selected_tau"] and entry["constraint_feasible"]
                        for entry in sweep
                    ),
                    **metrics,
                    **confidence_intervals,
                }
                benchmark_rows.append(row)
                for prediction in test_predictions:
                    prediction_rows.append({
                        "dataset_name": dataset_name,
                        "seed": seed,
                        "tau_star": tau,
                        **prediction,
                    })
                seed_predictions[method] = test_predictions
                for mask_rate, masked_test in stress_masks:
                    hidden_records = [
                        record for record in masked_test
                        if record["_stress_cwe_hidden"]
                    ]
                    hidden_predictions = (
                        _prediction_rows(
                            hidden_records, method, corpus, vectorizer,
                            tfidf_matrix, bm25_index,
                        )
                        if method in {
                            "M1_Direct_CWE",
                            "M4_Hybrid_CWE_BM25",
                            "M5_Hybrid_CWE_TFIDF",
                        }
                        else []
                    )
                    baseline_by_id = {
                        row["finding_id"]: row for row in test_predictions
                    }
                    hidden_by_id = {
                        row["finding_id"]: row for row in hidden_predictions
                    }
                    masked_predictions = []
                    for record in masked_test:
                        finding_id = int(record["finding_id"])
                        prediction = (
                            hidden_by_id[finding_id]
                            if record["_stress_cwe_hidden"]
                            and finding_id in hidden_by_id
                            else baseline_by_id[finding_id]
                        )
                        masked_predictions.append({
                            **prediction,
                            "stress_cwe_hidden": bool(
                                record["_stress_cwe_hidden"]
                            ),
                        })
                    missing_cwe_rows.extend(
                        _missing_cwe_stress_rows(
                            masked_predictions,
                            dataset_name,
                            method,
                            seed,
                            mask_rate,
                            tau,
                            capec_ids,
                        )
                    )
                if method == "M5_Hybrid_CWE_TFIDF":
                    for prediction in test_predictions:
                        if prediction["is_correct"]:
                            continue
                        cwe_candidates = direct_cwe_candidates(
                            prediction["raw_cwe"], corpus
                        )
                        if not prediction["raw_cwe"]:
                            error_group = "2_Missing_CWE_Lexical_Mismatch"
                        elif prediction["mapped_capec_id"] in cwe_candidates:
                            error_group = "1_CWE_Multi_CAPEC_Ambiguity"
                        else:
                            error_group = "3_Other_Mismatch"
                        error_cases.append({
                            "dataset_name": dataset_name,
                            "seed": seed,
                            "finding_id": prediction["finding_id"],
                            "tool_name": prediction["tool_name"],
                            "raw_cwe": prediction["raw_cwe"],
                            "ground_truth_capec": prediction["ground_truth_capec"],
                            "predicted_capec": prediction["mapped_capec_id"],
                            "error_group": error_group,
                            "explanation_terms": explain_tfidf_match(
                                prediction["message"],
                                prediction["mapped_capec_id"],
                                corpus,
                                vectorizer,
                            ),
                        })

            for baseline in ("M1_Direct_CWE", "M4_Hybrid_CWE_BM25"):
                proposed_rows = seed_predictions["M5_Hybrid_CWE_TFIDF"]
                baseline_rows = seed_predictions[baseline]
                dataset_mcnemar.setdefault(baseline, {})[str(seed)] = _mcnemar_exact(
                    [bool(row["is_correct"]) for row in proposed_rows],
                    [bool(row["is_correct"]) for row in baseline_rows],
                )

        dataset_thresholds = {
            method: float(np.median(values))
            for method, values in dataset_threshold_values.items()
            if values
        }
        tau_by_dataset[dataset_name] = dataset_thresholds
        mcnemar_output[dataset_name] = dataset_mcnemar

        for method in MAPPING_METHODS:
            method_rows = [
                row for row in benchmark_rows
                if row["dataset_name"] == dataset_name and row["method_name"] == method
            ]
            for summary_name, reducer in (
                ("Mean", np.mean), ("Std", lambda values: np.std(values, ddof=1)),
            ):
                summary: dict[str, Any] = {
                    "record_type": "summary",
                    "dataset_name": dataset_name,
                    "seed": summary_name,
                    "method_name": method,
                    "threshold_source": "validation_only",
                }
                metric_names = (
                    "tau_star", "top1_accuracy", "top3_accuracy", "top5_accuracy",
                    "recall_at_1", "recall_at_3", "recall_at_5", "mrr",
                    "ndcg_at_5", "macro_f1", "coverage", "auto_accept_rate",
                    "selective_accuracy", "review_rate",
                    "latency_ms_per_finding",
                )
                for metric in metric_names:
                    values = np.asarray([float(row[metric]) for row in method_rows])
                    summary[metric] = float(reducer(values))
                benchmark_rows.append(summary)

    # Use validation thresholds from the closest available labeled benchmark;
    # SAST scans themselves have no independent labels for threshold tuning.
    tau_by_dataset["REAL_SAST_SCANS"] = tau_by_dataset.get(
        "NIST_NVD_CVE", {}
    ).copy()
    (RESULTS_DIR / "frozen_thresholds.json").write_text(
        json.dumps({
            "thresholds_by_dataset_and_method": tau_by_dataset,
            "sast_threshold_source": "NIST_NVD_CVE validation",
            "review_rate_constraint": {
                "minimum": MIN_REVIEW_RATE,
                "maximum": MAX_REVIEW_RATE,
            },
            "seeds": selected_seeds,
        }, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    benchmark = pd.DataFrame(benchmark_rows)
    seed_frame = benchmark[benchmark["record_type"] == "seed"].copy()
    summary_frame = benchmark[
        (benchmark["record_type"] == "summary")
        & (benchmark["seed"] == "Mean")
    ].copy()
    m5_accuracy = summary_frame.loc[
        summary_frame["method_name"] == "M5_Hybrid_CWE_TFIDF"
    ].set_index("dataset_name")["top1_accuracy"]
    ablation = summary_frame.copy()
    ablation["reference_method"] = "M5_Hybrid_CWE_TFIDF"
    ablation["top1_accuracy_delta_vs_m5"] = ablation.apply(
        lambda row: float(
            row["top1_accuracy"] - m5_accuracy.get(row["dataset_name"], 0.0)
        ),
        axis=1,
    )
    threshold = pd.DataFrame(threshold_rows)
    predictions_frame = pd.DataFrame(prediction_rows)
    benchmark.to_csv(RESULTS_DIR / "experiment_metrics.csv", index=False)
    benchmark.to_csv(RESULTS_DIR / "multi_dataset_benchmark.csv", index=False)
    ablation.to_csv(RESULTS_DIR / "ablation_study.csv", index=False)
    seed_frame.to_csv(RESULTS_DIR / "seed_stability.csv", index=False)
    threshold.to_csv(RESULTS_DIR / "threshold_sweep.csv", index=False)
    predictions_frame.to_csv(RESULTS_DIR / "finding_predictions.csv", index=False)
    pd.DataFrame(missing_cwe_rows).to_csv(
        RESULTS_DIR / "missing_cwe_stress_test.csv", index=False
    )

    # Aggregate discordant outcomes descriptively across seeds; per-seed tests
    # remain separately available because repeated splits are not independent.
    for dataset_name, comparisons in mcnemar_output.items():
        for baseline, per_seed in comparisons.items():
            values = list(per_seed.values())
            only_m5 = sum(int(value["only_m5_correct"]) for value in values)
            only_base = sum(int(value["only_baseline_correct"]) for value in values)
            n = only_m5 + only_base
            comparisons[baseline]["summary"] = {
                "only_m5_correct": only_m5,
                "only_baseline_correct": only_base,
                "discordant_count": n,
                "exact_two_sided_p_value": (
                    float(binomtest(min(only_m5, only_base), n, 0.5).pvalue)
                    if n else 1.0
                ),
                "interpretation": "Descriptive pooled counts across repeated splits",
            }
    (RESULTS_DIR / "mcnemar_tests.json").write_text(
        json.dumps(mcnemar_output, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    grouped_errors: dict[str, int] = {
        "1_CWE_Multi_CAPEC_Ambiguity": 0,
        "2_Missing_CWE_Lexical_Mismatch": 0,
        "3_Other_Mismatch": 0,
    }
    for case in error_cases:
        grouped_errors[case["error_group"]] += 1
    (RESULTS_DIR / "error_analysis.json").write_text(
        json.dumps({
            "label_scope": "Labeled CWE_CAPEC and NVD_CVE test findings only",
            "method": "M5_Hybrid_CWE_TFIDF",
            "counting_unit": "Prediction occurrence across seed-specific test splits",
            "total_errors": len(error_cases),
            "unique_error_findings": len({
                (case["dataset_name"], case["finding_id"])
                for case in error_cases
            }),
            "group_counts": grouped_errors,
            "cases": error_cases,
        }, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return benchmark, ablation, threshold, seed_frame


def run_experiments(
    db_path: str | Path = DB_PATH,
    reports_path: str | Path | None = None,
    seeds: list[int] | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, list[dict[str, Any]]]:
    benchmark, ablation, threshold, _ = run_real_experiment(db_path, seeds)
    return benchmark, ablation, [{"threshold_sweep": threshold.to_dict("records")}]


def evaluate_ood_findings(
    db_path: str | Path = DB_PATH,
    ood_path: str | Path | None = None,
    tau_star: float | None = None,
    results_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Reject OOD evaluation until a provenance-backed labeled input is supplied."""

    raise ValueError(
        "OOD evaluation requires a registered public dataset with independent "
        "ground-truth labels; no such input is configured."
    )
