import json

import pandas as pd

from src.visualize import FIGURE_NAMES, generate_real_figures


def test_generates_actual_analysis_figures_from_results(tmp_path, monkeypatch):
    results_dir = tmp_path / "results"
    results_dir.mkdir()
    (results_dir / "eda_and_threat_model.json").write_text(
        json.dumps({
            "public_real_datasets": {
                "MITRE_CWE_CAPEC": {
                    "before_deduplication": 10,
                    "after_deduplication": 10,
                    "findings_by_split": {"train": 5, "val": 2, "test": 3},
                }
            },
            "canonical_group_disjoint_leakage": {},
        }),
        encoding="utf-8",
    )
    (results_dir / "xai_analysis.json").write_text(
        json.dumps({"samples": []}), encoding="utf-8"
    )
    pd.DataFrame([
        {
            "dataset_name": "MITRE_CWE_CAPEC",
            "method_name": "M5_Hybrid_CWE_TFIDF",
            "seed": 42,
            "ground_truth_capec": "CAPEC-1",
            "mapped_capec_id": "CAPEC-1",
            "confidence_score": 0.8,
            "is_correct": True,
        },
        {
            "dataset_name": "MITRE_CWE_CAPEC",
            "method_name": "M5_Hybrid_CWE_TFIDF",
            "seed": 42,
            "ground_truth_capec": "CAPEC-2",
            "mapped_capec_id": "CAPEC-1",
            "confidence_score": 0.4,
            "is_correct": False,
        },
    ]).to_csv(results_dir / "finding_predictions.csv", index=False)
    pd.DataFrame([
        {
            "record_type": "seed",
            "dataset_name": "MITRE_CWE_CAPEC",
            "method_name": "M5_Hybrid_CWE_TFIDF",
            "seed": 42,
            "top1_accuracy": 0.5,
        },
        {
            "record_type": "summary",
            "dataset_name": "MITRE_CWE_CAPEC",
            "method_name": "M5_Hybrid_CWE_TFIDF",
            "seed": "Mean",
            "top1_accuracy": 0.5,
        },
    ]).to_csv(results_dir / "experiment_metrics.csv", index=False)
    pd.DataFrame([{
        "record_type": "summary",
        "dataset_name": "MITRE_CWE_CAPEC",
        "method_name": "M5_Hybrid_CWE_TFIDF",
        "seed": "Mean",
        "top1_accuracy": 0.5,
        "top1_accuracy_delta_vs_m5": 0.0,
    }]).to_csv(results_dir / "ablation_study.csv", index=False)
    pd.DataFrame([
        {
            "dataset_name": "MITRE_CWE_CAPEC",
            "method_name": "M5_Hybrid_CWE_TFIDF",
            "tau": 0.3,
            "selected_tau": True,
            "selective_accuracy": 1.0,
            "auto_accept_rate": 0.5,
            "review_rate": 0.5,
        }
    ]).to_csv(results_dir / "threshold_sweep.csv", index=False)
    (results_dir / "explainability_samples.json").write_text(
        json.dumps([{
            "mapped_capec_id": "CAPEC-1",
            "explanation_terms": [{"term": "query", "weight": 0.8}],
            "token_occlusion": [{"term": "query", "delta_score": 0.2}],
        }]),
        encoding="utf-8",
    )

    from matplotlib.axes import Axes

    original_axvline = Axes.axvline
    tau_markers = []

    def record_tau_marker(self, x, *args, **kwargs):
        tau_markers.append(x)
        return original_axvline(self, x, *args, **kwargs)

    monkeypatch.setattr(Axes, "axvline", record_tau_marker)
    figures = generate_real_figures(results_dir)

    assert len(figures) == len(FIGURE_NAMES)
    assert {path.name for path in figures} == set(FIGURE_NAMES)
    assert all(path.is_file() and path.read_bytes().startswith(b"\x89PNG") for path in figures)
    assert tau_markers == [0.3]
