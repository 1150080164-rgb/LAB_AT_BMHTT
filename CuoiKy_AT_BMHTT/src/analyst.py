"""Persistence helpers for analyst approval and correction decisions."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    from .config import DB_PATH
    from .database import get_db_connection, init_db
except ImportError:
    from config import DB_PATH
    from database import get_db_connection, init_db


def _update(
    mapping_id: int,
    status: str,
    capec_id: str,
    db_path: str | Path,
    analyst_note: str = "",
) -> None:
    if not isinstance(mapping_id, int) or mapping_id < 1:
        raise ValueError("mapping_id must be a positive integer")
    capec_id = capec_id.strip()
    if not capec_id:
        raise ValueError("CAPEC ID cannot be empty")
    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        exists = connection.execute(
            "SELECT 1 FROM capec_patterns WHERE capec_id = ?",
            (capec_id,),
        ).fetchone()
        if exists is None:
            raise ValueError(f"CAPEC ID {capec_id} does not exist")
        with connection:
            mapping = connection.execute(
                """SELECT mapped_capec_id, analyst_corrected_capec
                   FROM mapping_results WHERE mapping_id = ?""",
                (mapping_id,),
            ).fetchone()
            if mapping is None:
                raise ValueError(f"Mapping ID {mapping_id} was not found")
            old_capec_id = (
                mapping["analyst_corrected_capec"] or mapping["mapped_capec_id"]
            )
            cursor = connection.execute(
                """UPDATE mapping_results
                   SET analyst_status = ?, analyst_corrected_capec = ?, updated_at = ?
                   WHERE mapping_id = ?""",
                (
                    status,
                    capec_id,
                    datetime.now(UTC).isoformat(),
                    mapping_id,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Mapping ID {mapping_id} was not found")
            connection.execute(
                """INSERT INTO analyst_audit_log
                   (mapping_id, old_capec_id, new_capec_id, analyst_note, timestamp)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    mapping_id,
                    old_capec_id,
                    capec_id,
                    analyst_note.strip(),
                    datetime.now(UTC).isoformat(),
                ),
            )
    except sqlite3.Error as exc:
        raise RuntimeError(f"Unable to update analyst decision: {exc}") from exc
    finally:
        connection.close()


def approve_mapping(
    mapping_id: int,
    mapped_capec_id: str,
    db_path: str | Path = DB_PATH,
    analyst_note: str = "",
) -> None:
    """Approve the model mapping and retain its CAPEC ID."""

    _update(mapping_id, "Approved", mapped_capec_id, db_path, analyst_note)


def correct_mapping(
    mapping_id: int,
    corrected_capec_id: str,
    db_path: str | Path = DB_PATH,
    analyst_note: str = "",
) -> None:
    """Store an analyst-corrected CAPEC ID."""

    _update(mapping_id, "Corrected", corrected_capec_id, db_path, analyst_note)


def get_analyst_summary(db_path: str | Path = DB_PATH) -> dict[str, Any]:
    """Return counts by analyst status and the total mapping count."""

    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        rows = connection.execute(
            """SELECT analyst_status, COUNT(*) AS count
               FROM mapping_results GROUP BY analyst_status"""
        ).fetchall()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Unable to read analyst summary: {exc}") from exc
    finally:
        connection.close()
    summary = {str(row["analyst_status"]): int(row["count"]) for row in rows}
    summary["total"] = sum(value for key, value in summary.items() if key != "total")
    return summary
