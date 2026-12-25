"""Reproducible real-data DT080 ingestion, evaluation, inference, and exports."""

from __future__ import annotations

import json
import platform
from datetime import UTC, datetime

import pandas as pd

try:
    from .capec_parser import update_capec_data
    from .config import DB_PATH, EXPERIMENT_SEEDS, RESULTS_DIR, XML_PATH
    from .database import get_db_connection, init_db
    from .experiments import run_real_experiment
    from .ingest import ingest_real_datasets
    from .mapping import load_capec_corpus, rank_tfidf_candidates, run_all_mappings
    from .metrics import export_real_data_eda
    from .real_datasets import download_real_sources, refresh_input_manifest
    from .visualize import generate_real_figures
    from .xai import occlusion_tokens
except ImportError:
    from capec_parser import update_capec_data
    from config import DB_PATH, EXPERIMENT_SEEDS, RESULTS_DIR, XML_PATH
    from database import get_db_connection, init_db
    from experiments import run_real_experiment
    from ingest import ingest_real_datasets
    from mapping import (
        load_capec_corpus,
        rank_tfidf_candidates,
        run_all_mappings,
    )
    from metrics import export_real_data_eda
    from real_datasets import download_real_sources, refresh_input_manifest
    from visualize import generate_real_figures
    from xai import occlusion_tokens


_RESULT_FILES = (
    "ablation_study.csv",
    "cv_5fold_metrics.csv",
    "eda_and_threat_model.json",
    "error_analysis.json",
    "experiment_metrics.csv",
    "explainability_samples.json",
    "finding_predictions.csv",
    "frozen_thresholds.json",
    "mcnemar_tests.json",
    "multi_dataset_benchmark.csv",
    "missing_cwe_stress_test.csv",
    "ood_evaluation.json",
    "real_sast_inference.csv",
    "run_metadata.json",
    "seed_stability.csv",
    "threshold_sweep.csv",
    "xai_analysis.json",
)
_FIGURE_FILES = (
    "fig1_data_and_splits.png",
    "fig1_datasets_and_cleaning.png",
    "fig2_model_comparison_ci.png",
    "fig2_roc_pr_curves.png",
    "fig3_confusion_matrix_and_sota.png",
    "fig3_seed_stability_and_errors.png",
    "fig4_stability_and_ablation.png",
    "fig4_threshold_and_explainability.png",
    "fig5_xai_shap_and_occlusion.png",
    "fig6_threshold_and_calibration.png",
)


def _clean_generated_results() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    for filename in _RESULT_FILES:
        path = RESULTS_DIR / filename
        if path.is_file():
            path.unlink()
    figures = RESULTS_DIR / "figures"
    figures.mkdir(parents=True, exist_ok=True)
    for filename in _FIGURE_FILES:
        path = figures / filename
        if path.is_file():
            path.unlink()


def _has_capec_data() -> bool:
    connection = get_db_connection(DB_PATH)
    try:
        return bool(
            connection.execute(
                "SELECT EXISTS(SELECT 1 FROM capec_patterns)"
            ).fetchone()[0]
        )
    finally:
        connection.close()


def _load_thresholds() -> dict[str, dict[str, float]]:
    payload = json.loads(
        (RESULTS_DIR / "frozen_thresholds.json").read_text(encoding="utf-8")
    )
    thresholds = payload["thresholds_by_dataset_and_method"]
    return {
        str(dataset): {
            str(method): float(value) for method, value in methods.items()
        }
        for dataset, methods in thresholds.items()
    }


def _export_sast_inference(
    tau_by_dataset: dict[str, dict[str, float]],
) -> tuple[int, list[dict[str, object]], dict[str, int | float]]:
    run_all_mappings(DB_PATH, tau_by_dataset=tau_by_dataset)
    connection = get_db_connection(DB_PATH)
    try:
        predictions = pd.read_sql_query(
            """SELECT r.mapping_id, f.finding_id, f.finding_id_text,
                      f.project_name, f.tool_name, f.rule_id, f.file_path,
                      f.line_number, f.raw_cwe, f.message, r.mapped_capec_id,
                      r.confidence_score, r.tau_star, r.routing_decision,
                      r.explanation_terms, r.remediation
               FROM mapping_results AS r
               JOIN sast_findings AS f ON f.finding_id = r.finding_id
               WHERE f.dataset_name IN (
                   'REAL_SAST_SCANS', 'OWASP_BENCHMARK_PYTHON'
               )
                 AND f.tool_name IN ('Bandit', 'Ruff')
                 AND r.method_name = 'M5_Hybrid_CWE_TFIDF'
               ORDER BY f.finding_id""",
            connection,
        )
    finally:
        connection.close()
    predictions.to_csv(RESULTS_DIR / "real_sast_inference.csv", index=False)
    total = len(predictions)
    remediation_count = int(
        predictions["remediation"].fillna("").astype(str).str.strip().ne("").sum()
    )
    routing_counts = predictions["routing_decision"].value_counts()
    sast_stats: dict[str, int | float] = {
        "total_findings": total,
        "remediation_nonempty_count": remediation_count,
        "remediation_nonempty_rate_percent": (
            round(remediation_count / total * 100, 4) if total else 0.0
        ),
        "priority_human_review_count": int(
            routing_counts.get("PRIORITY_HUMAN_REVIEW", 0)
        ),
        "auto_suggest_count": int(routing_counts.get("AUTO_SUGGEST", 0)),
    }
    samples = []
    corpus, vectorizer, matrix = load_capec_corpus(DB_PATH)
    for _, row in predictions.head(5).iterrows():
        terms = json.loads(str(row["explanation_terms"] or "[]"))
        raw_cwe = str(row["raw_cwe"] or "")
        mapped_capec = str(row["mapped_capec_id"] or "")

        def confidence_for_text(
            text: str,
            selected_cwe: str = raw_cwe,
            selected_capec: str = mapped_capec,
        ) -> float:
            ranked = rank_tfidf_candidates(
                text, corpus, vectorizer, matrix, selected_cwe or None
            )
            match = next(
                (score for capec_id, score in ranked if capec_id == selected_capec),
                0.0,
            )
            return float(match)

        occlusion = occlusion_tokens(
            str(row["message"]), confidence_for_text, top_n=5
        )
        samples.append({
            "mapping_id": int(row["mapping_id"]),
            "finding_id": int(row["finding_id"]),
            "project_name": str(row["project_name"]),
            "tool_name": str(row["tool_name"]),
            "message": str(row["message"]),
            "mapped_capec_id": mapped_capec,
            "confidence_score": float(row["confidence_score"]),
            "explanation_terms": terms,
            "token_occlusion": occlusion,
        })
    (RESULTS_DIR / "explainability_samples.json").write_text(
        json.dumps(samples, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (RESULTS_DIR / "xai_analysis.json").write_text(
        json.dumps({
            "scope": "Real SAST inference examples; no SAST ground-truth accuracy",
            "stopwords_removed": True,
            "token_occlusion_method": (
                "Remove each token from the original message and rerun the M5 "
                "TF-IDF retrieval score for the persisted CAPEC candidate."
            ),
            "samples": samples,
        }, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return len(predictions), samples, sast_stats


def main() -> None:
    started_at = datetime.now(UTC)
    _clean_generated_results()
    init_db(DB_PATH)
    download_real_sources()
    if not _has_capec_data():
        print("Loading MITRE CAPEC catalog...")
        count = update_capec_data(XML_PATH, db_path=DB_PATH)
        print(f"Loaded {count} CAPEC patterns.")

    ingest_summary = ingest_real_datasets(DB_PATH)
    refresh_input_manifest()
    benchmark, _, threshold, seed_frame = run_real_experiment(DB_PATH)
    thresholds = _load_thresholds()
    inference_count, _, sast_stats = _export_sast_inference(thresholds)
    eda = export_real_data_eda(DB_PATH, ingest_summary)
    figures = generate_real_figures()
    seed_rows = benchmark[benchmark["record_type"] == "seed"]
    test_findings_per_dataset = {
        str(dataset): int(group["finding_count"].iloc[0])
        for dataset, group in seed_rows.groupby("dataset_name")
    }

    metadata = {
        "started_at": started_at.isoformat(),
        "completed_at": datetime.now(UTC).isoformat(),
        "python_version": platform.python_version(),
        "seeds": list(EXPERIMENT_SEEDS),
        "labeled_benchmark_datasets": [
            "MITRE_CWE_CAPEC",
            "NIST_NVD_CVE",
            "OWASP_BENCHMARK_PYTHON",
        ],
        "sast_policy": "Inference only; excluded from mapping accuracy without gold labels.",
        "ingest_summary": ingest_summary,
        "capec_pattern_count": eda["capec_pattern_count"],
        "test_findings_per_dataset_per_seed": test_findings_per_dataset,
        "benchmark_seed_method_rows": len(seed_frame),
        "finding_prediction_rows": int(seed_rows["finding_count"].sum()),
        "sast_m5_predictions_persisted": inference_count,
        "sast_inference_statistics": sast_stats,
        "generated_figures": [path.name for path in figures],
        "threshold_sweep_rows": len(threshold),
        "missing_cwe_stress_rows": int(
            pd.read_csv(RESULTS_DIR / "missing_cwe_stress_test.csv").shape[0]
        ),
    }
    (RESULTS_DIR / "run_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("\nFinding-level benchmark summary (mean across seeds):")
    summary = benchmark[
        (benchmark["record_type"] == "summary")
        & (benchmark["seed"] == "Mean")
    ]
    columns = [
        "dataset_name", "method_name", "top1_accuracy", "top3_accuracy",
        "top5_accuracy", "recall_at_5", "mrr", "ndcg_at_5", "macro_f1",
        "coverage", "auto_accept_rate", "selective_accuracy",
        "review_rate", "latency_ms_per_finding",
    ]
    print(summary[columns].to_string(index=False, float_format=lambda x: f"{x:.4f}"))
    print("\nInput and group-split provenance:")
    print(json.dumps(eda, indent=2, ensure_ascii=False))
    print(f"\nPersisted M5 inference for {inference_count} real SAST findings.")
    print(f"Fresh result figures: {', '.join(path.name for path in figures)}")


if __name__ == "__main__":
    main()
