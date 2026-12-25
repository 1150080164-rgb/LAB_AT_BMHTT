# DT080: SAST-to-CWE/CAPEC Mapping

This repository is a reproducible prototype for mapping SAST findings to MITRE
CAPEC patterns and their mitigations. The pipeline uses Python, SQLite,
scikit-learn, pandas, matplotlib, Streamlit, Bandit, Ruff, and pytest.

## Data and provenance

The pipeline keeps three sources separate:

| Dataset | Current records | Labels and use |
|---|---:|---|
| `MITRE_CWE_CAPEC` | 336 | Complete MITRE CWE-to-CAPEC catalog relations; grouped by CWE |
| `NIST_NVD_CVE` | 500 | NVD CVEs with CWE values and complete derived MITRE CAPEC relations; grouped by CVE |
| `OWASP_BENCHMARK_PYTHON` | Recorded in `results/run_metadata.json` | Bandit/Ruff findings joined by `BenchmarkTest...` to OWASP expected results; grouped by test case |
| `REAL_SAST_SCANS` | Recorded in `results/run_metadata.json` | Remaining Bandit/Ruff findings, including Damn Vulnerable RESTaurant and unmatched OWASP findings; inference-only |

CAPEC labels for the MITRE and NVD datasets are complete CWE-to-CAPEC catalog
relations, not expert-labeled findings. OWASP provides official vulnerability
and CWE labels; the CAPEC label set is derived from those CWE values using the
MITRE catalog and is marked `OWASP_EXPECTED_CWE_PLUS_MITRE_CAPEC`. Only
scanner findings matched to positive OWASP test cases with a CWE-to-CAPEC
relation enter that benchmark. Other scanner findings remain inference-only.
Results measure catalog-relation consistency, not proof of real-world
remediation effectiveness. The direct-CWE baseline is expected to perform
strongly where target labels derive from the same CWE-to-CAPEC catalog.

Input URLs, terms/licenses, dataset versions, tool versions, timestamps, and
SHA-256 checksums are recorded in [`data/manifest.json`](data/manifest.json).
Raw source archives and scan reports are stored under `data/raw/`. The public
MITRE CAPEC source is
<https://capec.mitre.org/data/xml/capec_latest.xml>.

The current SAST corpus has 536 Bandit and 549 Ruff findings before
cross-tool duplicate groups are retained with their original tool provenance.
Canonical issue keys are used to report cross-tool overlap; scanner records are
not discarded merely because another tool reported the same issue.
The CAPEC database contains 559 patterns. The latest run persisted predictions
for 1,085 SAST findings: 1,082 have non-empty remediation, 679 are routed to
`PRIORITY_HUMAN_REVIEW`, and 406 to `AUTO_SUGGEST`.

## Methods and evaluation

The five retrieval methods are:

1. `M1_Direct_CWE` — direct CWE-to-CAPEC catalog lookup.
2. `M2_TFIDF_Only` — English-stopword-filtered word (1,2)-gram TF-IDF cosine.
3. `M3_BM25_Only` — Okapi BM25 (`k1=1.5`, `b=0.75`) with English stopwords removed.
4. `M4_Hybrid_CWE_BM25` — CWE candidate filtering followed by BM25 ranking.
5. `M5_Hybrid_CWE_TFIDF` — CWE candidate filtering followed by sublinear TF-IDF cosine.

The fixed seeds are `[42, 100, 2026, 7, 1234]`. MITRE records are group-split
by CWE, NVD records by CVE ID, and OWASP records by `BenchmarkTest` ID. The
CAPEC reference corpus is external to these finding splits. Thresholds are
chosen only from each validation split, constrained to a 15%-35% review rate
when feasible, and then applied unchanged to its test split. Unlabeled SAST
inference reuses the NVD validation thresholds and is excluded from accuracy
claims.

Reported finding-level multi-label metrics include Hit@1/3/5, Recall@1/3/5,
MRR, NDCG@5, Macro-F1, coverage, auto-accept rate, selective accuracy, review
rate, and measured latency. Finding-level bootstrap intervals and exact
two-sided McNemar tests are exported. Confidence scores are ranking scores;
they are not probability-calibrated. A separate missing-CWE stress test hides
30% and 50% of test findings' existing CWE values with fixed seeds, reuses the
validation-locked thresholds, and reports hidden, unhidden, and overall
cohorts in `results/missing_cwe_stress_test.csv`.

The full five-seed, three-dataset results are regenerated in
`results/experiment_metrics.csv`; the paired stress-test rows are in
`results/missing_cwe_stress_test.csv`. Do not quote the earlier two-dataset
summary as the final result after the OWASP benchmark is integrated.

The MITRE and NVD results are catalog-relation consistency results, not
independent evidence of operational vulnerability detection. The benchmark
uses the full relation sets; Hit@k and Recall@k therefore answer different
questions and should both be reported.

## Run on Windows

Run these commands from the repository root in PowerShell. `requirements-lock.txt`
pins the Python packages used for the verified Python 3.11.9 run; use
`requirements.txt` if you need the small direct-dependency list instead.

```powershell
py -3.11 -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-lock.txt
python -m src.pipeline
python -m pytest -q
python -m streamlit run .\src\dashboard.py
```

The pipeline downloads missing public inputs, updates the manifest, ingests
findings, evaluates labeled datasets, persists five-method predictions to
SQLite, exports M5 inference for real SAST findings, and generates figures.
The dashboard reads persisted M5 results and supports analyst approval or
correction with an SQLite audit log. Scanner reports are ingested from
manifest-tracked Bandit/Ruff files; the pipeline does not rerun those scanners.
Latest verification: `python -m pytest -q` reports 41 passed. Ruff passes on
the files changed for this task; broader `src`/`tests` linting still reports
pre-existing findings in unrelated files.

## Generated outputs

`results/` is regenerated by `python -m src.pipeline`:

- `experiment_metrics.csv`, `multi_dataset_benchmark.csv`,
  `seed_stability.csv`, and `ablation_study.csv`
- `finding_predictions.csv`, `threshold_sweep.csv`, and
  `frozen_thresholds.json`
- `mcnemar_tests.json`, `error_analysis.json`, and
  `explainability_samples.json`
- `missing_cwe_stress_test.csv`
- `real_sast_inference.csv` and `xai_analysis.json`
- `eda_and_threat_model.json` and `run_metadata.json`
- Six 300-DPI figures in `results/figures/`

`data/sast_mapping.db` contains source findings, CAPEC patterns, predictions,
analyst decisions, and `analyst_audit_log`. No OOD accuracy result is reported:
an independently labeled OOD dataset is not currently configured.

The paper replication card and the DOI-only bibliography transcribed from the
base paper are in [`docs/PAPER_REPLICATION_CARD.md`](docs/PAPER_REPLICATION_CARD.md)
and [`docs/REFERENCES_FROM_BASE_PAPER.md`](docs/REFERENCES_FROM_BASE_PAPER.md).
