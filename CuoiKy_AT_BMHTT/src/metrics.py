"""Evaluation metrics, bootstrap inference, EDA, and threat-model exports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

try:
    from .config import (
        AUTOMATED_LOOKUP_SECONDS,
        BOOTSTRAP_RESAMPLES,
        BOOTSTRAP_SEED,
        MANUAL_LOOKUP_SECONDS,
        RESULTS_DIR,
    )
    from .database import DEFAULT_DB_PATH, get_db_connection
except ImportError:
    from config import (
        AUTOMATED_LOOKUP_SECONDS,
        BOOTSTRAP_RESAMPLES,
        BOOTSTRAP_SEED,
        MANUAL_LOOKUP_SECONDS,
        RESULTS_DIR,
    )
    from database import DEFAULT_DB_PATH, get_db_connection


MODELED_TIME_SAVED_PCT = (
    (MANUAL_LOOKUP_SECONDS - AUTOMATED_LOOKUP_SECONDS)
    / MANUAL_LOOKUP_SECONDS
    * 100
)
# Backward-compatible name used by earlier callers and tests.
TIME_SAVED_PERCENT = MODELED_TIME_SAVED_PCT


def calculate_metrics(
    predictions: list[tuple[str | None, float]],
    findings: list[Any],
) -> dict[str, int | float]:
    """Calculate mapping accuracy and coverage for one prediction set."""

    total = len(findings)
    labeled = [
        bool(str(row.get("ground_truth_capec", "") or "").strip())
        if isinstance(row, dict)
        else bool(str(row["ground_truth_capec"] or "").strip())
        for row in findings
    ]
    mapped = [
        bool(prediction and prediction[0] and str(prediction[0]).strip())
        for prediction in predictions
    ]
    correct = []
    for index in range(total):
        ground_truth = (
            findings[index].get("ground_truth_capec")
            if isinstance(findings[index], dict)
            else findings[index]["ground_truth_capec"]
        )
        valid_capecs = {
            item.strip() for item in str(ground_truth or "").split("|")
            if item.strip()
        }
        correct.append(
            labeled[index]
            and mapped[index]
            and predictions[index][0] in valid_capecs
        )
    labeled_count = sum(labeled)
    return {
        "total_findings": total,
        "test_count": total,
        "labeled_test_count": labeled_count,
        "mapped_findings": sum(mapped),
        "correct_mappings": sum(correct),
        "coverage": (sum(mapped) / total * 100) if total else 0.0,
        "mapping_accuracy": (
            sum(correct) / labeled_count * 100 if labeled_count else 0.0
        ),
    }


def bootstrap_metric_ci(
    predictions: list[tuple[str | None, float]],
    findings: list[Any],
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> dict[str, float]:
    """Percentile 95% bootstrap intervals for accuracy and coverage."""

    if not findings:
        return {
            "acc_ci_low": 0.0, "acc_ci_high": 0.0,
            "cov_ci_low": 0.0, "cov_ci_high": 0.0,
        }
    rng = np.random.default_rng(seed)
    accuracy: list[float] = []
    coverage: list[float] = []
    count = len(findings)
    for _ in range(resamples):
        indexes = rng.integers(0, count, size=count)
        sampled_findings = [findings[int(index)] for index in indexes]
        sampled_predictions = [predictions[int(index)] for index in indexes]
        values = calculate_metrics(sampled_predictions, sampled_findings)
        accuracy.append(float(values["mapping_accuracy"]))
        coverage.append(float(values["coverage"]))
    acc_low, acc_high = np.percentile(accuracy, [2.5, 97.5])
    cov_low, cov_high = np.percentile(coverage, [2.5, 97.5])
    return {
        "acc_ci_low": round(float(acc_low), 4),
        "acc_ci_high": round(float(acc_high), 4),
        "cov_ci_low": round(float(cov_low), 4),
        "cov_ci_high": round(float(cov_high), 4),
    }


def paired_bootstrap_p_value(
    predictions_a: list[tuple[str | None, float]],
    predictions_b: list[tuple[str | None, float]],
    findings: list[Any],
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> float:
    """Two-sided paired bootstrap p-value for accuracy difference A minus B."""

    count = len(findings)
    if count == 0:
        return 1.0
    correct_a = np.array(
        [
            predictions_a[i][0] in _ground_truth_set(findings[i])
            for i in range(count)
        ],
        dtype=float,
    )
    correct_b = np.array(
        [
            predictions_b[i][0] in _ground_truth_set(findings[i])
            for i in range(count)
        ],
        dtype=float,
    )
    paired_difference = correct_a - correct_b
    rng = np.random.default_rng(seed)
    estimates = np.empty(resamples, dtype=float)
    for index in range(resamples):
        sample = rng.integers(0, count, size=count)
        estimates[index] = paired_difference[sample].mean()
    p_value = 2.0 * min(
        float(np.mean(estimates <= 0.0)),
        float(np.mean(estimates >= 0.0)),
    )
    return round(min(1.0, p_value), 6)


def _ground_truth(row: Any) -> str:
    if isinstance(row, dict):
        return str(row.get("ground_truth_capec", "") or "")
    return str(row["ground_truth_capec"] or "")


def _ground_truth_set(row: Any) -> set[str]:
    return {
        item.strip()
        for item in _ground_truth(row).split("|")
        if item.strip()
    }


def evaluate_metrics(
    db_path: str | Path = DEFAULT_DB_PATH,
) -> pd.DataFrame:
    """Calculate test metrics for every method stored in SQLite."""

    connection = get_db_connection(db_path)
    try:
        findings = pd.read_sql_query(
            """SELECT f.finding_id, f.ground_truth_capec, r.method_name,
                      r.mapped_capec_id
               FROM sast_findings f
               JOIN mapping_results r ON r.finding_id = f.finding_id
               WHERE f.split_type = 'test'
               ORDER BY r.method_name, f.finding_id""",
            connection,
        )
    finally:
        connection.close()
    if findings.empty:
        return pd.DataFrame(
            columns=["method_name", "test_count", "mapped_findings",
                     "correct_mappings", "coverage", "mapping_accuracy"]
        )
    rows = []
    for method, group in findings.groupby("method_name"):
        total = group["finding_id"].nunique()
        labeled = group["ground_truth_capec"].fillna("").astype(str).str.strip().ne("")
        mapped = group["mapped_capec_id"].fillna("").astype(str).str.strip().ne("")
        correct = pd.Series(False, index=group.index)
        for row_index, row in group.iterrows():
            correct.loc[row_index] = (
                str(row["mapped_capec_id"] or "")
                in _ground_truth_set(row)
            )
        rows.append(
            {
                "method_name": method,
                "test_count": total,
                "labeled_test_count": int(labeled.sum()),
                "mapped_findings": int(mapped.sum()),
                "correct_mappings": int(correct.sum()),
                "coverage": round(float(mapped.sum() / total * 100), 4)
                if total else 0.0,
                "mapping_accuracy": round(float(correct[labeled].sum()
                                                / labeled.sum() * 100), 4)
                if labeled.any() else 0.0,
                "modeled_time_saved_pct": round(MODELED_TIME_SAVED_PCT, 4),
                "time_saved": round(MODELED_TIME_SAVED_PCT, 4),
            }
        )
    return pd.DataFrame(rows)


def _raw_report_count(reports_path: Path) -> tuple[int, dict[str, int]]:
    try:
        payload = json.loads(reports_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read SAST reports '{reports_path}': {exc}") from exc
    if not isinstance(payload, dict):
        raise TypeError("Combined SAST report must be a JSON object")
    counts = {
        "Semgrep": len((payload.get("Semgrep") or {}).get("results", [])),
        "Bandit": len((payload.get("Bandit") or {}).get("results", [])),
        "CodeQL": sum(
            len(run.get("results", []))
            for run in (payload.get("CodeQL") or {}).get("runs", [])
        ),
    }
    return sum(counts.values()), counts


def export_eda_and_threat_model(
    db_path: str | Path = DEFAULT_DB_PATH,
    reports_path: str | Path | None = None,
) -> dict[str, Any]:
    """Export data quality, all split-pair leakage checks, and threat model."""

    connection = get_db_connection(db_path)
    try:
        capec = pd.read_sql_query(
            "SELECT capec_id, related_cwes FROM capec_patterns", connection
        )
        findings = pd.read_sql_query(
            """SELECT tool_name, file_path, rule_id, line_number, split_type,
                      ground_truth_capec
               FROM sast_findings""",
            connection,
        )
    finally:
        connection.close()

    total_findings = len(findings)
    split_sets = {
        split: set(
            zip(group["tool_name"], group["rule_id"], group["file_path"],
                group["line_number"])
        )
        for split, group in findings.groupby("split_type")
    }
    pairs = (("train", "val"), ("train", "test"), ("val", "test"))
    leakage_pairs = {
        f"{left}_{right}": len(
            split_sets.get(left, set()) & split_sets.get(right, set())
        )
        for left, right in pairs
    }
    linked_cwe_count = int(
        capec["related_cwes"].fillna("").astype(str).str.strip().ne("[]").sum()
    )
    raw_count = total_findings
    raw_tool_counts: dict[str, int] = {}
    if reports_path is not None and Path(reports_path).exists():
        raw_count, raw_tool_counts = _raw_report_count(Path(reports_path))
    duplicate_removed = raw_count - total_findings
    distribution = findings["ground_truth_capec"].value_counts().to_dict()
    max_class = max(distribution.values(), default=0)
    min_class = min(distribution.values(), default=0)
    ratio = round(max_class / min_class, 4) if min_class else None
    report = {
        "data_quality": {
            "total_capec_patterns": len(capec),
            "capec_patterns_with_related_cwe": linked_cwe_count,
            "capec_related_cwe_rate_percent": round(
                linked_cwe_count / len(capec) * 100 if len(capec) else 0.0, 4
            ),
            "sast_findings_before_deduplication": raw_count,
            "sast_findings_after_deduplication": total_findings,
            "duplicate_findings_removed": duplicate_removed,
            "duplicate_removal_rate_percent": round(
                duplicate_removed / raw_count * 100 if raw_count else 0.0, 4
            ),
            "raw_findings_by_tool": raw_tool_counts,
            "findings_by_tool_after_deduplication": {
                str(tool): int(count)
                for tool, count in findings["tool_name"].value_counts().items()
            },
            "findings_by_split": {
                str(split): int(count)
                for split, count in findings["split_type"].value_counts().items()
            },
            "class_imbalance": {
                "unique_ground_truth_classes": len(distribution),
                "max_class_count": max_class,
                "min_class_count": min_class,
                "max_to_min_ratio": ratio,
                "assessment": (
                    "high" if ratio is not None and ratio > 3
                    else "moderate" if ratio is not None and ratio > 1.5
                    else "low"
                ),
            },
            "train_test_leakage": {
                "pairwise_overlap_count": leakage_pairs,
                "overlap_count": sum(leakage_pairs.values()),
                "detected": any(leakage_pairs.values()),
                "status": "PASS" if not any(leakage_pairs.values()) else "FAIL",
            },
        },
        "threat_model": {
            "trust_boundary": [
                "External SAST tool output -> ingest validator",
                "Validated normalized findings -> internal SQLite database",
                "SQLite mapping results -> Streamlit Analyst interface",
            ],
            "assets": [
                "CAPEC dictionary and SHA-256 manifest",
                "SAST findings and ground-truth labels",
                "Mapping confidence scores, explanations, and analyst decisions",
            ],
            "risks": [
                {
                    "risk": "Input report poisoning",
                    "impact": "Malformed findings can bias mappings and metrics.",
                    "controls": ["Schema validation", "Stable-key deduplication",
                                 "Independent validation and test splits"],
                },
                {
                    "risk": "Synthetic label bias",
                    "impact": "Benchmark results may not generalize to production findings.",
                    "controls": ["Disclose synthetic data", "OOD sanity set",
                                 "Report error groups and uncertainty"],
                },
                {
                    "risk": "Unauthorized analyst correction",
                    "impact": "Mapping decisions can be altered by an unauthorized user.",
                    "controls": ["Parameterized SQLite updates",
                                 "Retain original mapping separately"],
                },
            ],
            "assumptions": [
                "CAPEC is public and the checksum is recorded.",
                "Analyst access to the local dashboard is trusted.",
                "Synthetic SAST data contains no personal or secret data.",
            ],
        },
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / "eda_and_threat_model.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return report


def export_real_data_eda(
    db_path: str | Path = DEFAULT_DB_PATH,
    ingest_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Export real-public-dataset counts and group-disjoint leakage."""

    connection = get_db_connection(db_path)
    try:
        findings = pd.read_sql_query(
            """SELECT finding_id, tool_name, rule_id, file_path, line_number,
                      split_type, dataset_name, finding_id_text, source_url,
                      raw_cwe, project_name, canonical_issue_key,
                      ground_truth_source, split_group_key
               FROM sast_findings""",
            connection,
        )
        capec_count = int(connection.execute(
            "SELECT COUNT(*) FROM capec_patterns"
        ).fetchone()[0])
    finally:
        connection.close()
    datasets = {}
    leakage = {}
    for dataset_name, group in findings.groupby("dataset_name"):
        split_group_sets = {
            split: set(
                group.loc[group["split_type"] == split, "split_group_key"]
                .dropna().astype(str)
            )
            for split in ("train", "val", "test")
        }
        sets = {
            split: set(
                group.loc[
                    group["split_type"] == split, "canonical_issue_key"
                ].dropna()
            )
            for split in ("train", "val", "test")
        }
        pairs = {
            "train_val": len(sets["train"] & sets["val"]),
            "train_test": len(sets["train"] & sets["test"]),
            "val_test": len(sets["val"] & sets["test"]),
        }
        split_group_overlap = {
            "train_val": len(
                split_group_sets["train"] & split_group_sets["val"]
            ),
            "train_test": len(
                split_group_sets["train"] & split_group_sets["test"]
            ),
            "val_test": len(
                split_group_sets["val"] & split_group_sets["test"]
            ),
        }
        cwe_sets = {
            split: {
                item.strip().upper()
                for value in group.loc[
                    group["split_type"] == split, "raw_cwe"
                ].dropna().astype(str)
                for item in value.split("|")
                if item.strip()
            }
            for split in ("train", "val", "test")
        }
        cwe_overlap = {
            "train_val": len(cwe_sets["train"] & cwe_sets["val"]),
            "train_test": len(cwe_sets["train"] & cwe_sets["test"]),
            "val_test": len(cwe_sets["val"] & cwe_sets["test"]),
        }
        before = int(
            (ingest_summary or {}).get("before", {}).get(
                str(dataset_name), len(group)
            )
        )
        tool_counts = {
            str(tool): int(count)
            for tool, count in group["tool_name"].value_counts().items()
        }
        project_splits = {
            str(project): sorted(
                group.loc[group["project_name"] == project, "split_type"]
                .dropna().astype(str).unique().tolist()
            )
            for project in group["project_name"].dropna().unique()
        }
        canonical_tools: dict[str, set[str]] = {}
        for _, row in group.dropna(subset=["canonical_issue_key"]).iterrows():
            canonical_tools.setdefault(
                str(row["canonical_issue_key"]), set()
            ).add(str(row["tool_name"]))
        cross_tool_groups = sum(
            len(tools) > 1 for tools in canonical_tools.values()
        )
        cross_tool_extra_findings = sum(
            len(tools) - 1 for tools in canonical_tools.values() if len(tools) > 1
        )
        datasets[str(dataset_name)] = {
            "before_deduplication": before,
            "after_deduplication": len(group),
            "within_tool_duplicates_removed": max(0, before - len(group)),
            "cross_tool_duplicate_groups_retained_for_provenance": int(cross_tool_groups),
            "cross_tool_duplicate_findings_retained_for_provenance": int(cross_tool_extra_findings),
            "findings_by_tool": tool_counts,
            "findings_by_ground_truth_source": {
                str(source): int(count)
                for source, count in group["ground_truth_source"]
                .fillna("UNLABELED").value_counts().items()
            },
            "findings_by_split": {
                str(split): int(count)
                for split, count in group["split_type"].value_counts().items()
            },
            "project_split_membership": project_splits,
        }
        leakage[str(dataset_name)] = {
            "split_policy": (
                "inference_only_no_benchmark_split"
                if dataset_name == "REAL_SAST_SCANS"
                else (
                    "grouped_by_primary_cwe"
                    if dataset_name == "MITRE_CWE_CAPEC"
                    else (
                        "grouped_by_benchmark_test_id"
                        if dataset_name == "OWASP_BENCHMARK_PYTHON"
                        else "grouped_by_cve_id"
                    )
                )
            ),
            "split_group_key_overlap": split_group_overlap,
            "canonical_issue_key_overlap": pairs,
            "primary_cwe_overlap": cwe_overlap,
            "canonical_group_overlap_count": sum(pairs.values()),
            "primary_cwe_overlap_count": sum(cwe_overlap.values()),
        }
    report = {
        "capec_pattern_count": capec_count,
        "public_real_datasets": datasets,
        "canonical_group_disjoint_leakage": leakage,
        "project_split_overlap_report": {
            name: value["project_split_membership"]
            for name, value in datasets.items()
        },
        "sast_evaluation_policy": (
            "REAL_SAST_SCANS are inference-only unless an independent labeled "
            "gold subset is supplied."
        ),
        "synthetic_data_used_in_benchmark": False,
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / "eda_and_threat_model.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return report


if __name__ == "__main__":
    print(evaluate_metrics().to_string(index=False))
