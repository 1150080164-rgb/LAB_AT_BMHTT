"""Streamlit review dashboard backed by persisted M5 inference results."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pandas as pd
import streamlit as st

try:
    from .analyst import approve_mapping, correct_mapping
    from .database import DEFAULT_DB_PATH, get_db_connection, init_db
except ImportError:
    from analyst import approve_mapping, correct_mapping
    from database import DEFAULT_DB_PATH, get_db_connection, init_db


PROJECT_ROOT = Path(__file__).resolve().parents[1]
RESULTS_METRICS_PATH = PROJECT_ROOT / "results" / "experiment_metrics.csv"
M5_METHOD = "M5_Hybrid_CWE_TFIDF"

st.set_page_config(page_title="SAST-CAPEC Mapping Dashboard", layout="wide")


@st.cache_data
def load_metrics(path: str | Path = RESULTS_METRICS_PATH) -> pd.DataFrame:
    metrics_path = Path(path)
    if not metrics_path.exists():
        return pd.DataFrame()
    return pd.read_csv(metrics_path)


def load_mapping_rows(
    tools: list[str] | None = None,
    statuses: list[str] | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> pd.DataFrame:
    """Load live SAST predictions, retaining actual mapping row identifiers."""

    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        query = """
            SELECT r.mapping_id, f.finding_id, f.project_name, f.tool_name,
                   f.rule_id, f.file_path, f.line_number, f.raw_cwe, f.message,
                   r.mapped_capec_id, c.name AS capec_name,
                   r.confidence_score, r.tau_star, r.routing_decision,
                   r.analyst_status, r.analyst_corrected_capec,
                   r.explanation_terms,
                   COALESCE(NULLIF(r.remediation, ''), c.mitigations, '') AS remediation
            FROM mapping_results AS r
            JOIN sast_findings AS f ON f.finding_id = r.finding_id
            LEFT JOIN capec_patterns AS c ON c.capec_id = r.mapped_capec_id
            WHERE f.dataset_name IN (
                    'REAL_SAST_SCANS', 'OWASP_BENCHMARK_PYTHON'
                )
              AND f.tool_name IN ('Bandit', 'Ruff')
              AND r.method_name = ?
        """
        parameters: list[object] = [M5_METHOD]
        if tools:
            query += " AND f.tool_name IN (" + ", ".join("?" for _ in tools) + ")"
            parameters.extend(tools)
        if statuses:
            query += " AND r.analyst_status IN (" + ", ".join("?" for _ in statuses) + ")"
            parameters.extend(statuses)
        query += """
            ORDER BY
                CASE r.routing_decision
                    WHEN 'PRIORITY_HUMAN_REVIEW' THEN 0
                    ELSE 1
                END,
                CASE r.analyst_status WHEN 'Pending' THEN 0 ELSE 1 END,
                r.confidence_score ASC,
                f.finding_id ASC
        """
        return pd.read_sql_query(query, connection, params=parameters)
    except (sqlite3.Error, pd.errors.DatabaseError) as exc:
        raise RuntimeError(f"Unable to load dashboard findings: {exc}") from exc
    finally:
        connection.close()


def load_mapping_detail(
    mapping_id: int,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> pd.Series | None:
    """Load one persisted M5 result using its mapping_id primary key."""

    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        row = connection.execute(
            """SELECT r.mapping_id, f.finding_id, f.project_name, f.tool_name,
                      f.rule_id, f.file_path, f.line_number, f.raw_cwe,
                      f.message, r.mapped_capec_id, c.name AS capec_name,
                      r.confidence_score, r.tau_star, r.routing_decision,
                      r.analyst_status, r.analyst_corrected_capec,
                      r.explanation_terms,
                      COALESCE(NULLIF(r.remediation, ''), c.mitigations, '') AS remediation
               FROM mapping_results AS r
               JOIN sast_findings AS f ON f.finding_id = r.finding_id
               LEFT JOIN capec_patterns AS c ON c.capec_id = r.mapped_capec_id
               WHERE r.mapping_id = ?
                 AND f.dataset_name IN (
                     'REAL_SAST_SCANS', 'OWASP_BENCHMARK_PYTHON'
                 )
                 AND f.tool_name IN ('Bandit', 'Ruff')
                 AND r.method_name = ?""",
            (mapping_id, M5_METHOD),
        ).fetchone()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Unable to load mapping detail: {exc}") from exc
    finally:
        connection.close()
    return pd.Series(dict(row)) if row is not None else None


def update_analyst_review(
    mapping_id: int,
    status: str,
    corrected_capec: str,
    analyst_note: str = "",
    db_path: str | Path = DEFAULT_DB_PATH,
) -> None:
    if status == "Approved":
        approve_mapping(mapping_id, corrected_capec, db_path, analyst_note)
    elif status == "Corrected":
        correct_mapping(mapping_id, corrected_capec, db_path, analyst_note)
    else:
        raise ValueError("Analyst status must be Approved or Corrected")


def render_dashboard() -> None:
    st.title("SAST-CAPEC Mapping Dashboard")
    st.caption(
        "Live M5 predictions from SQLite; OWASP labels are used only for "
        "the registered BenchmarkPython test cases."
    )

    metrics = load_metrics()
    if not metrics.empty:
        summaries = metrics[
            (metrics["record_type"] == "summary")
            & (metrics["dataset_name"].isin([
                "MITRE_CWE_CAPEC", "NIST_NVD_CVE", "OWASP_BENCHMARK_PYTHON"
            ]))
            & (metrics["seed"] == "Mean")
        ]
        if not summaries.empty:
            st.subheader("Labeled benchmark summary (mean across seeds)")
            st.dataframe(
                summaries[
                    [
                        "dataset_name", "method_name", "top1_accuracy",
                        "top3_accuracy", "top5_accuracy", "recall_at_5",
                        "mrr", "ndcg_at_5", "macro_f1",
                        "coverage", "selective_accuracy",
                        "latency_ms_per_finding",
                    ]
                ],
                width="stretch",
                hide_index=True,
            )

    st.sidebar.header("Filters")
    tools = st.sidebar.multiselect(
        "Scanner", ["Bandit", "Ruff"], default=["Bandit", "Ruff"]
    )
    statuses = st.sidebar.multiselect(
        "Analyst status",
        ["Pending", "Approved", "Corrected"],
        default=["Pending", "Approved", "Corrected"],
    )
    try:
        rows = load_mapping_rows(tools, statuses)
    except RuntimeError as exc:
        st.error(str(exc))
        return

    if rows.empty:
        st.info("No persisted SAST mappings match the selected filters. Run the pipeline first.")
        return

    tau_values = sorted(float(value) for value in rows["tau_star"].dropna().unique())
    st.metric("Frozen validation threshold(s)", ", ".join(f"{value:.4f}" for value in tau_values))
    display_columns = [
        "mapping_id", "finding_id", "project_name", "tool_name", "rule_id",
        "message", "mapped_capec_id", "capec_name", "confidence_score",
        "tau_star", "routing_decision", "analyst_status", "remediation",
    ]
    priority = rows[rows["routing_decision"] == "PRIORITY_HUMAN_REVIEW"]
    suggestions = rows[rows["routing_decision"] == "AUTO_SUGGEST"]
    st.subheader("Priority Human Review")
    st.dataframe(priority[display_columns], width="stretch", hide_index=True)
    st.subheader("Auto-Suggest")
    st.dataframe(suggestions[display_columns], width="stretch", hide_index=True)

    st.subheader("Analyst review")
    mapping_ids = rows["mapping_id"].astype(int).tolist()
    mapping_id = int(st.selectbox("Mapping ID", mapping_ids))
    detail = load_mapping_detail(mapping_id)
    if detail is None:
        st.error(f"Mapping ID {mapping_id} is no longer available.")
        return
    st.dataframe(
        detail[
            [
                "mapping_id", "finding_id", "project_name", "tool_name",
                "rule_id", "file_path", "line_number", "message",
                "mapped_capec_id", "confidence_score", "tau_star",
            ]
        ].to_frame().T,
        width="stretch",
        hide_index=True,
    )
    st.markdown("**Explanation terms**")
    try:
        terms = json.loads(str(detail["explanation_terms"] or "[]"))
    except json.JSONDecodeError as exc:
        st.error(f"Invalid persisted explanation JSON: {exc}")
        terms = []
    st.write(terms or "No shared informative terms were found.")
    st.markdown("**CAPEC mitigation**")
    st.write(detail["remediation"] or "No mitigation is available in the CAPEC record.")

    default_capec = str(
        detail["analyst_corrected_capec"] or detail["mapped_capec_id"] or ""
    )
    with st.form("analyst_review_form"):
        capec_id = st.text_input("CAPEC ID", value=default_capec)
        note = st.text_area("Analyst note")
        approve, correct = st.columns(2)
        approved = approve.form_submit_button("Approve")
        corrected = correct.form_submit_button("Correct")
    if approved or corrected:
        status = "Approved" if approved else "Corrected"
        try:
            update_analyst_review(mapping_id, status, capec_id, note)
        except (ValueError, RuntimeError) as exc:
            st.error(str(exc))
        else:
            st.success(f"Mapping {mapping_id} saved as {status}.")
            st.rerun()


if __name__ == "__main__":
    render_dashboard()
