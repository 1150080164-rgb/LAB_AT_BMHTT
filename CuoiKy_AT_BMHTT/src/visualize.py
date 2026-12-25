"""Generate analysis figures from actual pipeline result artifacts."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.calibration import calibration_curve
from sklearn.metrics import (
    confusion_matrix,
    precision_recall_curve,
    roc_curve,
)

try:
    from .config import RESULTS_DIR
except ImportError:
    from config import RESULTS_DIR


FIGURE_NAMES = (
    "fig1_datasets_and_cleaning.png",
    "fig2_roc_pr_curves.png",
    "fig3_confusion_matrix_and_sota.png",
    "fig4_stability_and_ablation.png",
    "fig5_xai_shap_and_occlusion.png",
    "fig6_threshold_and_calibration.png",
)


def _read_csv(path: Path) -> pd.DataFrame:
    return pd.read_csv(path) if path.exists() else pd.DataFrame()


def _read_json(path: Path) -> dict:
    if not path.exists():
        return {}
    value = json.loads(path.read_text(encoding="utf-8"))
    return value if isinstance(value, dict) else {}


def _save(fig: plt.Figure, path: Path) -> None:
    fig.tight_layout()
    fig.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def _figure_data_and_splits(eda: dict, output: Path) -> None:
    datasets = eda.get("public_real_datasets", {})
    fig, axes = plt.subplots(1, 2, figsize=(13, 5))
    names = list(datasets)
    if names:
        before = [datasets[name].get("before_deduplication", 0) for name in names]
        after = [datasets[name].get("after_deduplication", 0) for name in names]
        x = np.arange(len(names))
        axes[0].bar(x - 0.18, before, 0.36, label="Before dedup")
        axes[0].bar(x + 0.18, after, 0.36, label="Stored findings")
        axes[0].set_xticks(x, names, rotation=15, ha="right")
        axes[0].legend(frameon=False)
    axes[0].set_ylabel("Finding count")
    axes[0].set_title("Dataset counts")

    split_names = ("train", "val", "test")
    split_totals = {
        split: sum(
            int(dataset.get("findings_by_split", {}).get(split, 0))
            for dataset in datasets.values()
        )
        for split in split_names
    }
    axes[1].bar(
        ["Train", "Validation", "Test"],
        [split_totals[split] for split in split_names],
        color=["#4C78A8", "#F2CF5B", "#59A14F"],
    )
    axes[1].set_ylabel("Findings")
    axes[1].set_title("Persisted group split")
    leak_count = sum(
        int(item.get("canonical_group_overlap_count", 0))
        for item in eda.get("canonical_group_disjoint_leakage", {}).values()
    )
    axes[1].text(
        0.98, 0.95, f"Canonical group overlap = {leak_count}",
        transform=axes[1].transAxes, ha="right", va="top",
    )
    _save(fig, output / FIGURE_NAMES[0])


def _figure_curves(predictions: pd.DataFrame, output: Path) -> None:
    fig, axes = plt.subplots(1, 3, figsize=(17, 5))
    if not predictions.empty:
        for (dataset, method), group in predictions.groupby(
            ["dataset_name", "method_name"]
        ):
            y_true = group["is_correct"].astype(int).to_numpy()
            scores = group["confidence_score"].astype(float).to_numpy()
            label = f"{dataset.replace('_', ' ')} / {method[:2]}"
            if len(np.unique(y_true)) == 2:
                fpr, tpr, _ = roc_curve(y_true, scores)
                axes[0].plot(fpr, tpr, label=label)
            precision, recall, _ = precision_recall_curve(y_true, scores)
            axes[1].plot(recall, precision, label=label)
            if len(np.unique(y_true)) == 2:
                fraction, mean_predicted = calibration_curve(
                    y_true, scores, n_bins=8, strategy="quantile"
                )
                axes[2].plot(mean_predicted, fraction, marker="o", label=label)
    axes[0].plot([0, 1], [0, 1], linestyle="--", color="gray", label="Chance")
    axes[2].plot([0, 1], [0, 1], linestyle="--", color="gray", label="Perfect calibration")
    axes[0].set(xlabel="False positive rate", ylabel="True positive rate", title="ROC")
    axes[1].set(xlabel="Recall", ylabel="Precision", title="Precision–Recall")
    axes[2].set(
        xlabel="Mean confidence score",
        ylabel="Observed top-1 correctness",
        title="Calibration",
    )
    for axis in axes:
        handles, _ = axis.get_legend_handles_labels()
        if handles:
            axis.legend(fontsize=6, frameon=False)
    _save(fig, output / FIGURE_NAMES[1])


def _figure_confusion(predictions: pd.DataFrame, output: Path) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))
    selected = predictions[
        predictions["method_name"] == "M5_Hybrid_CWE_TFIDF"
    ] if not predictions.empty else predictions
    if not selected.empty:
        top_labels = [
            label for label, _ in pd.Series(
                [
                    item
                    for value in selected["ground_truth_capec"].astype(str)
                    for item in value.split("|")
                    if item
                ]
            ).value_counts().head(8).items()
        ]
        other = "Other"
        matrix_labels = top_labels + [other]
        actual = []
        predicted = []
        for _, row in selected.iterrows():
            truths = [
                value for value in str(row["ground_truth_capec"]).split("|")
                if value
            ]
            actual_label = truths[0] if truths else other
            predicted_label = str(row["mapped_capec_id"] or other)
            actual.append(actual_label if actual_label in top_labels else other)
            predicted.append(
                predicted_label if predicted_label in top_labels else other
            )
        matrix = confusion_matrix(
            actual, predicted, labels=matrix_labels
        )
        image = axes[0].imshow(matrix, cmap="Blues")
        fig.colorbar(image, ax=axes[0], fraction=0.046)
        axes[0].set_xticks(range(len(matrix_labels)), matrix_labels, rotation=45, ha="right")
        axes[0].set_yticks(range(len(matrix_labels)), matrix_labels)
        axes[0].set_xlabel("Predicted CAPEC")
        axes[0].set_ylabel("First listed ground-truth CAPEC")
        axes[0].set_title("M5 CAPEC confusion matrix (top classes)")
        axes[0].text(
            0.02, -0.26,
            "Multi-label caveat: matrix uses the first listed CAPEC only; "
            "ranking metrics use the full relation set.",
            transform=axes[0].transAxes,
            fontsize=8,
            va="top",
        )
        axes[1].bar(
            ["Correct", "Incorrect"],
            [
                int(selected["is_correct"].astype(bool).sum()),
                int((~selected["is_correct"].astype(bool)).sum()),
            ],
            color=["#59A14F", "#E15759"],
        )
        axes[1].set_ylabel("Test predictions across seeds")
        axes[1].set_title("Finding-level top-1 outcomes")
    else:
        axes[0].set_title("No labeled finding predictions")
        axes[1].set_axis_off()
    _save(fig, output / FIGURE_NAMES[2])


def _figure_stability(
    metrics: pd.DataFrame,
    ablation: pd.DataFrame,
    output: Path,
) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    seeds = metrics[
        metrics.get("record_type", pd.Series(dtype=str)) == "seed"
    ] if not metrics.empty else metrics
    if not seeds.empty:
        seeds.boxplot(
            column="top1_accuracy",
            by=["dataset_name", "method_name"],
            ax=axes[0],
            rot=35,
        )
        axes[0].set_title("Top-1 stability across fixed seeds")
        axes[0].set_xlabel("Dataset / retrieval method")
        axes[0].set_ylabel("Finding-level top-1 accuracy")
    else:
        axes[0].set_title("No seed metrics")
    if not ablation.empty:
        selected = ablation[
            (ablation.get("record_type", pd.Series(dtype=str)) == "summary")
            & (ablation.get("seed", pd.Series(dtype=str)).astype(str) == "Mean")
        ].copy()
        if selected.empty:
            selected = ablation.copy()
        selected["display_method"] = selected["method_name"].str.replace(
            "_", " ", regex=False
        )
        selected["group"] = (
            selected["dataset_name"].str.replace("_", " ", regex=False)
            + " / " + selected["display_method"]
        )
        selected.sort_values(
            ["dataset_name", "method_name"], ascending=[True, False]
        ).plot(
            kind="barh",
            x="group",
            y="top1_accuracy",
            ax=axes[1],
            legend=False,
            color="#4C78A8",
        )
        axes[1].set_title("Ablation / retrieval variant Top-1")
        axes[1].set_xlabel("Mean Top-1 accuracy")
        axes[1].set_ylabel("")
    else:
        axes[1].set_title("No ablation results")
        axes[1].set_axis_off()
    fig.suptitle("")
    _save(fig, output / FIGURE_NAMES[3])


def _figure_xai(samples: dict | list, output: Path) -> None:
    sample_list = samples if isinstance(samples, list) else samples.get("samples", [])
    fig, axes = plt.subplots(1, 2, figsize=(13, 5))
    if sample_list:
        sample = sample_list[0]
        explanations = sample.get("explanation_terms", [])
        if explanations:
            axes[0].barh(
                [item["term"] for item in explanations][::-1],
                [item["weight"] for item in explanations][::-1],
                color="#4C78A8",
            )
        axes[0].set_title(f"Shared TF-IDF terms for {sample.get('mapped_capec_id', '')}")
        occlusion = sample.get("token_occlusion", [])
        if occlusion:
            axes[1].barh(
                [item["term"] for item in occlusion][::-1],
                [item["delta_score"] for item in occlusion][::-1],
                color="#F28E2B",
            )
        axes[1].set_title("Real-text token occlusion Δ score")
        axes[1].set_xlabel("Score before − after token removal")
    else:
        axes[0].set_title("No explainability samples")
        axes[1].set_axis_off()
    _save(fig, output / FIGURE_NAMES[4])


def _figure_threshold(threshold: pd.DataFrame, output: Path) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(13, 5))
    if not threshold.empty:
        m5 = threshold[
            threshold["method_name"] == "M5_Hybrid_CWE_TFIDF"
        ]
        selected_tau = m5[
            m5["selected_tau"].astype(str).str.lower().isin({"true", "1"})
        ] if "selected_tau" in m5 else pd.DataFrame()
        for dataset, group in m5.groupby("dataset_name"):
            aggregated = group.groupby("tau", as_index=False)[
                ["selective_accuracy", "auto_accept_rate", "review_rate"]
            ].mean()
            axes[0].plot(
                aggregated["tau"],
                aggregated["selective_accuracy"],
                label=f"{dataset} selective accuracy",
            )
            axes[0].plot(
                aggregated["tau"],
                aggregated["auto_accept_rate"],
                linestyle="--",
                label=f"{dataset} auto-accept rate",
            )
            axes[0].plot(
                aggregated["tau"],
                aggregated["review_rate"],
                linestyle=":",
                label=f"{dataset} review rate",
            )
            chosen = selected_tau[selected_tau["dataset_name"] == dataset]
            if not chosen.empty:
                tau_star = float(chosen["tau"].median())
                axes[0].axvline(
                    tau_star,
                    color="#E15759",
                    linestyle="--",
                    alpha=0.8,
                    label=f"{dataset} median frozen τ* = {tau_star:.3f}",
                )
    axes[0].set(xlabel="Validation threshold τ", ylabel="Rate", title="M5 validation sweep")
    handles, _ = axes[0].get_legend_handles_labels()
    if handles:
        axes[0].legend(fontsize=7, frameon=False)
    axes[1].set_axis_off()
    axes[1].text(
        0.0, 0.85,
        "Thresholds are selected on validation only.\n"
        "SAST inference reuses the NVD validation threshold;\n"
        "SAST is not used to tune or claim mapping accuracy.",
        va="top",
    )
    _save(fig, output / FIGURE_NAMES[5])


def generate_real_figures(
    results_dir: str | Path = RESULTS_DIR,
    db_path: str | Path | None = None,
) -> list[Path]:
    del db_path
    results = Path(results_dir)
    output = results / "figures"
    output.mkdir(parents=True, exist_ok=True)
    eda = _read_json(results / "eda_and_threat_model.json")
    predictions = _read_csv(results / "finding_predictions.csv")
    metrics = _read_csv(results / "experiment_metrics.csv")
    threshold = _read_csv(results / "threshold_sweep.csv")
    ablation = _read_csv(results / "ablation_study.csv")
    xai = _read_json(results / "xai_analysis.json")
    samples_path = results / "explainability_samples.json"
    samples = (
        json.loads(samples_path.read_text(encoding="utf-8"))
        if samples_path.exists() else xai
    )
    _figure_data_and_splits(eda, output)
    _figure_curves(predictions, output)
    _figure_confusion(predictions, output)
    _figure_stability(metrics, ablation, output)
    _figure_xai(samples, output)
    _figure_threshold(threshold, output)
    return [output / name for name in FIGURE_NAMES]


generate_figures = generate_real_figures
