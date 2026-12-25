import pytest
from scipy.stats import binomtest

from src import experiments as experiment_module
from src.experiments import (
    _bootstrap_ci,
    _mcnemar_exact,
    _metrics,
    _missing_cwe_masks,
    _prediction_rows,
    _select_threshold,
    evaluate_ood_findings,
)
from src.ingest import group_split_records


def test_validation_threshold_obeys_review_rate_and_marks_one_tau():
    validation_predictions = [
        {
            "mapped_capec_id": f"CAPEC-{index}",
            "confidence_score": index / 20,
            "is_correct": index >= 7,
        }
        for index in range(1, 21)
    ]

    tau_star, sweep = _select_threshold(validation_predictions)

    selected = next(row for row in sweep if row["selected_tau"])
    assert tau_star == selected["tau"]
    assert 0.15 <= selected["review_rate"] <= 0.35
    assert sum(row["selected_tau"] for row in sweep) == 1


def test_group_split_is_cwe_disjoint_and_sast_is_inference_only():
    records = [
        {
            "dataset_name": "MITRE_CWE_CAPEC",
            "finding_id": index,
            "raw_cwe": f"CWE-{index // 2}",
        }
        for index in range(20)
    ]
    splits = group_split_records(records, seed=42)
    groups = {
        split: {record["split_group_key"] for record in values}
        for split, values in splits.items()
    }
    assert not groups["train"] & groups["val"]
    assert not groups["train"] & groups["test"]
    assert not groups["val"] & groups["test"]

    nvd_records = [
        {
            "dataset_name": "NIST_NVD_CVE",
            "finding_id": index,
            "finding_id_text": f"CVE-{index}",
            "raw_cwe": "CWE-79",
        }
        for index in range(20)
    ]
    nvd_splits = group_split_records(nvd_records, seed=42)
    assert [len(nvd_splits[name]) for name in ("train", "val", "test")] == [
        10, 4, 6
    ]

    sast = [{"dataset_name": "REAL_SAST_SCANS", "finding_id": 1}]
    assert group_split_records(sast, seed=42) == {"inference": sast}


def test_owasp_split_groups_all_scanner_rows_by_benchmark_test_id():
    records = [
        {
            "dataset_name": "OWASP_BENCHMARK_PYTHON",
            "finding_id": index,
            "finding_id_text": f"scanner:{index}",
            "file_path": f"testfiles/BenchmarkTest{case:05d}.py",
        }
        for case in range(10)
        for index in (case * 2, case * 2 + 1)
    ]

    splits = group_split_records(records, seed=42)

    membership = {}
    for split, rows in splits.items():
        for row in rows:
            membership.setdefault(row["split_group_key"], set()).add(split)
    assert len(membership) == 10
    assert all(len(splits_for_case) == 1 for splits_for_case in membership.values())


def test_bootstrap_intervals_are_bounded_on_finding_resamples():
    predictions = [
        {
            "ground_truth_capec": "CAPEC-1",
            "mapped_capec_id": "CAPEC-1",
            "confidence_score": 0.9,
            "is_correct": True,
            "latency_ms_per_finding": 0.1,
        },
        {
            "ground_truth_capec": "CAPEC-2",
            "mapped_capec_id": "CAPEC-1",
            "confidence_score": 0.3,
            "is_correct": False,
            "latency_ms_per_finding": 0.2,
        },
    ]

    intervals = _bootstrap_ci(predictions, 0.5, ["CAPEC-1", "CAPEC-2"], seed=42)

    assert 0 <= intervals["top1_accuracy_ci_low"]
    assert intervals["top1_accuracy_ci_low"] <= intervals["top1_accuracy_ci_high"] <= 1
    assert 0 <= intervals["coverage_ci_low"] <= intervals["coverage_ci_high"] <= 1


def test_multilabel_recall_and_ndcg_use_all_valid_capec_labels():
    predictions = [{
        "ground_truth_capec": "CAPEC-1|CAPEC-2",
        "mapped_capec_id": "CAPEC-2",
        "confidence_score": 0.8,
        "top5_capec_ids": "CAPEC-2|CAPEC-3|CAPEC-1",
        "is_correct": True,
        "first_hit_rank": 1,
        "latency_ms_per_finding": 0.1,
    }]

    metrics = _metrics(predictions, 0.5, ["CAPEC-1", "CAPEC-2", "CAPEC-3"])

    assert metrics["top1_accuracy"] == 1
    assert metrics["recall_at_1"] == 0.5
    assert metrics["recall_at_3"] == 1
    assert metrics["recall_at_5"] == 1
    assert 0.91 < metrics["ndcg_at_5"] < 0.93


def test_missing_cwe_masks_are_seeded_and_preserve_ground_truth():
    records = [
        {
            "finding_id": index,
            "raw_cwe": "CWE-89" if index < 10 else "",
            "ground_truth_capec": "CAPEC-1|CAPEC-2",
        }
        for index in range(20)
    ]

    masks = _missing_cwe_masks(records, seed=42)
    repeat = _missing_cwe_masks(records, seed=42)

    assert [rate for rate, _ in masks] == [0.3, 0.5]
    for (rate, masked), (_, repeated) in zip(masks, repeat):
        assert [row["_stress_cwe_hidden"] for row in masked] == [
            row["_stress_cwe_hidden"] for row in repeated
        ]
        hidden = [row for row in masked if row["_stress_cwe_hidden"]]
        assert len(hidden) == round(10 * rate)
        assert all(not row["raw_cwe"] for row in hidden)
        assert all(
            row["ground_truth_capec"] == "CAPEC-1|CAPEC-2"
            for row in hidden
        )


def test_prediction_measurement_warms_up_once_before_timing(monkeypatch):
    calls = []

    def fake_rank(*_args):
        calls.append(True)
        return [("CAPEC-1", 0.8)]

    monkeypatch.setattr(experiment_module, "_rank", fake_rank)
    predictions = _prediction_rows(
        [{
            "finding_id": 1,
            "ground_truth_capec": "CAPEC-1",
            "message": "example finding",
        }],
        "M1_Direct_CWE",
        object(),
        object(),
        object(),
        object(),
    )

    assert len(calls) == 2
    assert predictions[0]["is_correct"] is True
    assert predictions[0]["latency_ms_per_finding"] >= 0


def test_mcnemar_uses_two_sided_exact_binomial_probability():
    result = _mcnemar_exact(
        proposed_correct=[True] * 25,
        baseline_correct=[False] * 25,
    )
    assert result["exact_two_sided_p_value"] == pytest.approx(
        binomtest(0, 25, 0.5).pvalue
    )


def test_ood_evaluation_rejects_unproven_labels(tmp_path):
    with pytest.raises(ValueError, match="independent"):
        evaluate_ood_findings(tmp_path / "unused.db")
