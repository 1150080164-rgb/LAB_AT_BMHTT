"""Generate CAPEC-grounded mock SAST findings and persist a clean split."""

from __future__ import annotations

import json
import random
import re
import sqlite3
from pathlib import Path
from typing import Any

try:
    from .config import DB_PATH, REPORTS_PATH, TEST_RATIO, TRAIN_RATIO, VAL_RATIO
    from .database import get_db_connection, init_db
    from .models import infer_cwe_for_sast
    from .real_datasets import (
        RAW_DIR,
        load_owasp_expected_results,
        parse_cwe_records,
        parse_nvd_records,
    )
except ImportError:
    from config import DB_PATH, REPORTS_PATH, TEST_RATIO, TRAIN_RATIO, VAL_RATIO
    from database import get_db_connection, init_db
    from models import infer_cwe_for_sast
    from real_datasets import (
        RAW_DIR,
        load_owasp_expected_results,
        parse_cwe_records,
        parse_nvd_records,
    )


TARGET_RECORD_COUNT = 120
DUPLICATE_RECORD_COUNT = 15
MOCK_RANDOM_SEED = 2026
SPLIT_RANDOM_STATE = 42


def _as_path(filepath: str | Path) -> Path:
    path = Path(filepath)
    return path if path.is_absolute() else Path(__file__).resolve().parents[1] / path


def _normalize_cwe(value: str | int | None) -> str | None:
    if value is None or not str(value).strip():
        return None
    text = str(value).strip().upper()
    return text if text.startswith("CWE-") else f"CWE-{text}"


def _read_capec_candidates(db_path: str | Path) -> list[dict[str, Any]]:
    connection = get_db_connection(db_path)
    try:
        rows = connection.execute(
            """SELECT capec_id, name, description, related_cwes
               FROM capec_patterns
               WHERE TRIM(COALESCE(name, '')) <> ''
                 AND TRIM(COALESCE(description, '')) <> ''
               ORDER BY capec_id"""
        ).fetchall()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Unable to load CAPEC candidates: {exc}") from exc
    finally:
        connection.close()

    candidates = []
    for row in rows:
        try:
            related = json.loads(row["related_cwes"] or "[]")
        except json.JSONDecodeError:
            related = []
        cwes = [_normalize_cwe(item) for item in related]
        candidates.append(
            {
                "capec_id": str(row["capec_id"]),
                "name": str(row["name"]),
                "description": str(row["description"]),
                "related_cwes": [item for item in cwes if item],
            }
        )
    if not candidates:
        raise ValueError("CAPEC corpus is empty; load CAPEC data before ingest")
    return candidates


_SAST_MESSAGES = (
    "SQL injection detected in user-controlled input.",
    "Hardcoded credential found in application source.",
    "Untrusted data reaches an operating-system command.",
    "Unsafe HTML rendering may allow cross-site scripting.",
    "Weak cryptographic operation detected in security-sensitive code.",
    "External input controls a file path without validation.",
    "Insecure deserialization of attacker-controlled data detected.",
    "Access control validation is missing on a protected operation.",
)


def normalize_semgrep(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize a native Semgrep JSON report."""

    records = []
    for index, result in enumerate(payload.get("results", [])):
        start = result.get("start") or {}
        metadata = (
            result.get("extra", {}).get("metadata")
            or result.get("metadata")
            or {}
        )
        cwe = metadata.get("cwe")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else None
        records.append(
            {
                "tool_name": "Semgrep",
                "rule_id": str(result.get("check_id", "")),
                "file_path": str(result.get("path", "")),
                "line_number": start.get("line", 0),
                "raw_cwe": cwe,
                "message": str(result.get("extra", {}).get("message", "")),
                "ground_truth_capec": str(
                    result.get("_ground_truth", "")
                ),
            }
        )
    return records


def normalize_bandit(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize a native Bandit JSON report."""

    records = []
    for result in payload.get("results", []):
        issue_cwe = result.get("issue_cwe") or {}
        records.append(
            {
                "tool_name": "Bandit",
                "rule_id": str(result.get("test_id", "")),
                "file_path": str(result.get("filename", "")),
                "line_number": result.get("line_number", 0),
                "raw_cwe": (
                    None
                    if issue_cwe.get("id") is None
                    else str(issue_cwe.get("id"))
                ),
                "message": str(result.get("issue_text", "")),
                "ground_truth_capec": str(result.get("_ground_truth", "")),
            }
        )
    return records


def normalize_codeql_sarif(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize native CodeQL SARIF 2.x results."""

    records = []
    for run in payload.get("runs", []):
        for result in run.get("results", []):
            location = (result.get("locations") or [{}])[0]
            physical = location.get("physicalLocation") or {}
            artifact = physical.get("artifactLocation") or {}
            region = physical.get("region") or {}
            properties = result.get("properties") or {}
            cwe = properties.get("cwe")
            if cwe is None:
                tags = properties.get("tags") or []
                cwe = next(
                    (tag for tag in tags if str(tag).upper().startswith("CWE-")),
                    None,
                )
            records.append(
                {
                    "tool_name": "CodeQL",
                    "rule_id": str(result.get("ruleId", "")),
                    "file_path": str(artifact.get("uri", "")),
                    "line_number": region.get("startLine", 0),
                    "raw_cwe": None if cwe is None else str(cwe),
                    "message": str(
                        (result.get("message") or {}).get("text", "")
                    ),
                    "ground_truth_capec": str(
                        result.get("_ground_truth", "")
                    ),
                }
            )
    return records


def _message_for(candidate: dict[str, Any], index: int, generic: bool = False) -> str:
    template = _SAST_MESSAGES[index % len(_SAST_MESSAGES)]
    name_tokens = [
        token.strip(".,:;()-")
        for token in candidate["name"].split()
        if len(token.strip(".,:;()-")) >= 5
    ]
    hint = name_tokens[index % len(name_tokens)] if name_tokens else "security"
    if generic:
        return (
            f"{template} Review the {hint} context and validate external input."
        )
    return f"{template} Related detector context: {hint}."


def generate_mock_reports(
    filepath: str | Path = REPORTS_PATH,
    db_path: str | Path = DB_PATH,
) -> int:
    """Generate 105 unique CAPEC-grounded findings plus 15 duplicates."""

    destination = _as_path(filepath)
    destination.parent.mkdir(parents=True, exist_ok=True)
    rng = random.Random(MOCK_RANDOM_SEED)
    candidates = _read_capec_candidates(db_path)
    with_cwe = [item for item in candidates if item["related_cwes"]]
    if not with_cwe:
        raise ValueError("CAPEC corpus has no CWE-linked patterns")

    cwe_frequency: dict[str, int] = {}
    for item in with_cwe:
        for cwe in item["related_cwes"]:
            cwe_frequency[cwe] = cwe_frequency.get(cwe, 0) + 1
    unique_cwe_candidates = [
        item for item in with_cwe
        if any(cwe_frequency[cwe] == 1 for cwe in item["related_cwes"])
    ]

    tools = ("Semgrep", "Bandit", "CodeQL")
    records: list[dict[str, Any]] = []
    for index in range(TARGET_RECORD_COUNT - DUPLICATE_RECORD_COUNT):
        if index % 10 < 7 and unique_cwe_candidates:
            candidate = unique_cwe_candidates[index % len(unique_cwe_candidates)]
        else:
            candidate = candidates[index % len(candidates)]
        record: dict[str, Any] = {
            "tool_name": tools[index % len(tools)],
            "rule_id": f"DT080-{index % 18:03d}",
            "file_path": f"src/sample_{index % 35:02d}.py",
            "line_number": 10 + (index * 13) % 480,
            "raw_cwe": None,
            "message": _message_for(candidate, index, generic=index % 20 < 3),
            "ground_truth_capec": candidate["capec_id"],
        }
        if rng.random() < 0.70:
            cwe_source = (
                candidate if candidate["related_cwes"]
                else with_cwe[index % len(with_cwe)]
            )
            preferred_cwes = [
                cwe for cwe in cwe_source["related_cwes"]
                if cwe_frequency.get(cwe) == 1
            ]
            record["raw_cwe"] = rng.choice(preferred_cwes or cwe_source["related_cwes"])
        records.append(record)

    duplicate_indices = rng.sample(range(len(records)), DUPLICATE_RECORD_COUNT)
    records.extend(records[index].copy() for index in duplicate_indices)
    rng.shuffle(records)
    by_tool = {tool: [] for tool in tools}
    for record in records:
        tool = record["tool_name"]
        if tool == "Semgrep":
            by_tool[tool].append(
                {
                    "check_id": record["rule_id"],
                    "path": record["file_path"],
                    "start": {"line": record["line_number"]},
                    "extra": {
                        "message": record["message"],
                        "metadata": {"cwe": record["raw_cwe"]},
                    },
                    "_ground_truth": record["ground_truth_capec"],
                }
            )
        elif tool == "Bandit":
            by_tool[tool].append(
                {
                    "test_id": record["rule_id"],
                    "filename": record["file_path"],
                    "line_number": record["line_number"],
                    "issue_text": record["message"],
                    "issue_cwe": {"id": record["raw_cwe"]},
                    "_ground_truth": record["ground_truth_capec"],
                }
            )
        else:
            by_tool[tool].append(
                {
                    "ruleId": record["rule_id"],
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": record["file_path"]},
                                "region": {"startLine": record["line_number"]},
                            }
                        }
                    ],
                    "message": {"text": record["message"]},
                    "properties": {"cwe": record["raw_cwe"]},
                    "_ground_truth": record["ground_truth_capec"],
                }
            )

    native_payloads = {
        "Semgrep": {"results": by_tool["Semgrep"]},
        "Bandit": {"results": by_tool["Bandit"]},
        "CodeQL": {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": by_tool["CodeQL"]}],
        },
    }
    for tool, payload in native_payloads.items():
        suffix = {"Semgrep": ".semgrep", "Bandit": ".bandit", "CodeQL": ".codeql"}[tool]
        destination.with_name(destination.stem + suffix + destination.suffix).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    destination.write_text(
        json.dumps(native_payloads, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return len(records)


def _validate_record(record: Any, index: int) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError(f"Finding at index {index} must be a JSON object")
    required = (
        "tool_name", "rule_id", "file_path", "line_number",
        "raw_cwe", "message", "ground_truth_capec",
    )
    missing = [field for field in required if field not in record]
    if missing:
        raise ValueError(f"Finding at index {index} is missing: {', '.join(missing)}")
    if not isinstance(record["line_number"], int) or isinstance(record["line_number"], bool):
        raise TypeError(f"Finding at index {index} has invalid line_number")
    for field in ("tool_name", "rule_id", "file_path", "message"):
        if not isinstance(record[field], str):
            raise TypeError(f"Finding at index {index} has invalid {field} type")
        if not record[field].strip():
            raise ValueError(f"Finding at index {index} has invalid {field}")
    if not isinstance(record.get("ground_truth_capec", ""), str):
        raise TypeError(f"Finding at index {index} has invalid ground_truth_capec")
    if record["raw_cwe"] is not None and not isinstance(record["raw_cwe"], str):
        raise TypeError(f"Finding at index {index} has invalid raw_cwe")
    return record


def _read_reports(
    filepath: str | Path,
    tool_name: str | None = None,
) -> list[dict[str, Any]]:
    path = _as_path(filepath)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read SAST report '{path}': {exc}") from exc
    if isinstance(payload, list):
        return [_validate_record(record, index) for index, record in enumerate(payload)]
    if not isinstance(payload, dict):
        raise TypeError("SAST report must contain a JSON array or native object")

    adapters = {
        "Semgrep": normalize_semgrep,
        "Bandit": normalize_bandit,
        "CodeQL": normalize_codeql_sarif,
    }
    if tool_name:
        if tool_name not in adapters:
            raise ValueError(f"Unsupported SAST tool: {tool_name}")
        normalized = adapters[tool_name](payload)
    else:
        payloads = (
            ("Semgrep", payload.get("Semgrep")),
            ("Bandit", payload.get("Bandit")),
            ("CodeQL", payload.get("CodeQL")),
        )
        normalized = []
        for name, native in payloads:
            if native is not None:
                normalized.extend(adapters[name](native))
    if not normalized:
        raise ValueError("SAST report contains no findings")
    return [_validate_record(record, index) for index, record in enumerate(normalized)]


def ingest_and_split_data(
    filepath: str | Path = REPORTS_PATH,
    db_path: str | Path = DB_PATH,
    random_state: int = SPLIT_RANDOM_STATE,
    tool_name: str | None = None,
) -> dict[str, int]:
    """Deduplicate findings, split independently, and replace SQLite findings."""

    original = _read_reports(filepath, tool_name)
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for record in original:
        key = (
            record["tool_name"], record["rule_id"],
            record["file_path"], record["line_number"],
        )
        if key not in seen:
            seen.add(key)
            unique.append(record)

    if not unique:
        raise ValueError("SAST report contains no unique findings")
    if not abs(TRAIN_RATIO + VAL_RATIO + TEST_RATIO - 1.0) < 1e-9:
        raise ValueError("Train, validation, and test ratios must sum to 1.0")

    shuffled = list(unique)
    random.Random(random_state).shuffle(shuffled)
    train_count = int(len(shuffled) * TRAIN_RATIO)
    val_count = int(len(shuffled) * VAL_RATIO)
    train = shuffled[:train_count]
    validation = shuffled[train_count:train_count + val_count]
    test = shuffled[train_count + val_count:]
    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        with connection:
            connection.execute("DELETE FROM sast_findings")
            connection.executemany(
                """INSERT INTO sast_findings
                   (tool_name, rule_id, file_path, line_number, raw_cwe,
                    message, ground_truth_capec, split_type)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        record["tool_name"], record["rule_id"], record["file_path"],
                        record["line_number"], record["raw_cwe"], record["message"],
                        record["ground_truth_capec"], split_type,
                    )
                    for records, split_type in (
                        (train, "train"),
                        (validation, "val"),
                        (test, "test"),
                    )
                    for record in records
                ],
            )
    finally:
        connection.close()
    return {
        "initial_count": len(original),
        "deduplicated_count": len(unique),
        "train_count": len(train),
        "val_count": len(validation),
        "test_count": len(test),
    }


def normalize_real_bandit(payload: dict[str, Any], source_name: str) -> list[dict[str, Any]]:
    records = []
    for result in payload.get("results", []):
        issue_cwe = result.get("issue_cwe") or {}
        cwe_id = issue_cwe.get("id")
        raw_cwe = f"CWE-{cwe_id}" if cwe_id not in (None, "") else None
        filename = str(result.get("filename", "")).replace("\\", "/")
        filename = _project_relative_path(filename, source_name)
        records.append({
            "finding_id_text": f"{source_name}:B:{filename}:{result.get('line_number', 0)}:{result.get('test_id', '')}",
            "dataset_name": "REAL_SAST_SCANS",
            "project_name": source_name,
            "tool_name": "Bandit",
            "rule_id": str(result.get("test_id", "")),
            "file_path": filename,
            "line_number": int(result.get("line_number", 0) or 0),
            "raw_cwe": raw_cwe,
            "message": str(result.get("issue_text", "")),
            "ground_truth_capec": "",
            "ground_truth_source": None,
            "source_url": f"bandit_real:{source_name}",
        })
    return records


def normalize_ruff_sarif(payload: dict[str, Any], source_name: str) -> list[dict[str, Any]]:
    records = []
    for run in payload.get("runs", []):
        for result in run.get("results", []):
            locations = result.get("locations") or [{}]
            physical = locations[0].get("physicalLocation") or {}
            artifact = physical.get("artifactLocation") or {}
            region = physical.get("region") or {}
            uri = str(artifact.get("uri", "")).replace("file:///", "").replace("\\", "/")
            uri = _project_relative_path(uri, source_name)
            message = result.get("message") or {}
            text = message.get("text") if isinstance(message, dict) else str(message)
            records.append({
                "finding_id_text": f"{source_name}:R:{uri}:{region.get('startLine', 0)}:{result.get('ruleId', '')}",
                "dataset_name": "REAL_SAST_SCANS",
                "project_name": source_name,
                "tool_name": "Ruff",
                "rule_id": str(result.get("ruleId", "")),
                "file_path": uri,
                "line_number": int(region.get("startLine", 0) or 0),
                "raw_cwe": None,
                "message": str(text or ""),
                "ground_truth_capec": "",
                "ground_truth_source": None,
                "source_url": f"ruff_real:{source_name}",
            })
    return records


def _project_relative_path(file_path: str, project_name: str) -> str:
    normalized = file_path.replace("\\", "/").strip("/")
    lowered = normalized.lower()
    markers = {
        "damn_restaurant": "damn-vulnerable-restaurant-api-game-main/",
        "owasp_benchmarkpython": "benchmarkpython-main/",
    }
    marker = markers.get(project_name)
    if marker and marker in lowered:
        normalized = normalized[lowered.index(marker) + len(marker):]
    return normalized.casefold()


def canonical_issue_key(record: dict[str, Any]) -> str:
    """Create a cross-tool key without replacing original tool provenance."""

    raw_cwe = record.get("raw_cwe")
    inferred = infer_cwe_for_sast(record)
    normalized_cwe = _normalize_cwe(str(raw_cwe) if raw_cwe else inferred)
    rule_id = str(record.get("rule_id", "")).strip().casefold()
    category = normalized_cwe or (
        f"rulecat-{rule_id[:1]}" if rule_id else "rulecat-unknown"
    )
    project = str(record.get("project_name", "")).strip().casefold()
    file_path = _project_relative_path(str(record.get("file_path", "")), project)
    line = int(record.get("line_number", 0) or 0)
    return f"{project}|{file_path}|{line}|{category}"


def group_split_records(
    records: list[dict[str, Any]],
    seed: int = 42,
) -> dict[str, list[dict[str, Any]]]:
    """Split labeled benchmark records by primary CWE; keep SAST inference-only."""

    if not records:
        raise ValueError("No real findings available for group split")
    if records[0].get("dataset_name") == "REAL_SAST_SCANS":
        return {"inference": records}

    rng = random.Random(seed)
    shuffled = list(records)
    rng.shuffle(shuffled)
    groups: dict[str, list[dict[str, Any]]] = {}
    for record in shuffled:
        dataset = record.get("dataset_name")
        if dataset == "MITRE_CWE_CAPEC":
            group = str(record.get("raw_cwe") or record.get("finding_id"))
        elif dataset == "NIST_NVD_CVE":
            group = str(record.get("finding_id_text") or record.get("finding_id"))
        elif dataset == "OWASP_BENCHMARK_PYTHON":
            path_match = re.search(
                r"BenchmarkTest\d+",
                str(record.get("file_path") or ""),
                re.IGNORECASE,
            )
            group = str(
                record.get("benchmark_test_id")
                or (path_match.group(0) if path_match else "")
                or record.get("finding_id_text")
                or record.get("finding_id")
            )
        elif dataset == "REAL_SAST_SCANS":
            group = canonical_issue_key(record)
        else:
            group = str(record.get("finding_id_text") or record.get("finding_id"))
        record["split_group_key"] = group
        groups.setdefault(group, []).append(record)
    keys = list(groups)
    rng.shuffle(keys)
    train_count = int(len(keys) * TRAIN_RATIO)
    val_count = int(len(keys) * VAL_RATIO)
    train_keys = set(keys[:train_count])
    val_keys = set(keys[train_count:train_count + val_count])
    splits = {"train": [], "val": [], "test": []}
    for key, values in groups.items():
        if key in train_keys:
            splits["train"].extend(values)
        elif key in val_keys:
            splits["val"].extend(values)
        else:
            splits["test"].extend(values)
    return splits


def ingest_real_datasets(
    db_path: str | Path = DB_PATH,
    seed: int = 42,
) -> dict[str, Any]:
    """Ingest CWE, NVD, Bandit and Ruff real public data without synthetic findings."""

    init_db(db_path)
    cwe_records = parse_cwe_records(db_path)
    nvd_records = parse_nvd_records(db_path)
    for record in cwe_records:
        record["finding_id_text"] = record["finding_id"]
        record["project_name"] = "mitre_cwe"
        record["ground_truth_source"] = "MITRE_CWE_CAPEC_CATALOG_RELATION"
        record["canonical_issue_key"] = (
            f"mitre_cwe|{record['raw_cwe']}|{record['ground_truth_capec']}"
        )
    for record in nvd_records:
        record["finding_id_text"] = record["finding_id"]
        record["project_name"] = "nist_nvd"
        record["ground_truth_source"] = "NVD_CWE_PLUS_MITRE_CAPEC_RELATION"
        record["canonical_issue_key"] = record["finding_id"]

    sast_records = []
    bandit_paths = [
        (RAW_DIR / "bandit_restaurant.json", "damn_restaurant"),
        (RAW_DIR / "bandit_benchmark.json", "owasp_benchmarkpython"),
    ]
    ruff_paths = [
        (RAW_DIR / "ruff_restaurant.sarif.json", "damn_restaurant"),
        (RAW_DIR / "ruff_benchmark.sarif.json", "owasp_benchmarkpython"),
    ]
    for path, source_name in bandit_paths:
        if path.exists():
            sast_records.extend(normalize_real_bandit(
                json.loads(path.read_text(encoding="utf-8")), source_name
            ))
    for path, source_name in ruff_paths:
        if path.exists():
            sast_records.extend(normalize_ruff_sarif(
                json.loads(path.read_text(encoding="utf-8")), source_name
            ))

    owasp_labels = load_owasp_expected_results(db_path)
    def matching_owasp_label(record: dict[str, Any]) -> dict[str, Any] | None:
        if record.get("project_name") != "owasp_benchmarkpython":
            return None
        match = re.search(
            r"BenchmarkTest\d+",
            str(record.get("file_path") or ""),
            re.IGNORECASE,
        )
        return (
            owasp_labels.get(match.group(0).casefold())
            if match else None
        )

    raw_owasp_count = sum(
        bool(
            (label := matching_owasp_label(record))
            and label["real_vulnerability"]
            and label["ground_truth_capec"]
        )
        for record in sast_records
    )
    before = {
        "MITRE_CWE_CAPEC": len(cwe_records),
        "NIST_NVD_CVE": len(nvd_records),
        "OWASP_BENCHMARK_PYTHON": raw_owasp_count,
        "REAL_SAST_SCANS": len(sast_records) - raw_owasp_count,
    }
    unique_sast = []
    seen = set()
    for record in sast_records:
        key = (
            record["tool_name"], record["rule_id"],
            record["file_path"], record["line_number"],
        )
        if key not in seen:
            seen.add(key)
            record["canonical_issue_key"] = canonical_issue_key(record)
            unique_sast.append(record)

    owasp_records = []
    inference_records = []
    for record in unique_sast:
        label = matching_owasp_label(record)
        if (
            record.get("project_name") == "owasp_benchmarkpython"
            and label
            and label["real_vulnerability"]
            and label["ground_truth_capec"]
        ):
            record.update({
                "dataset_name": "OWASP_BENCHMARK_PYTHON",
                "benchmark_test_id": label["benchmark_test_id"],
                "raw_cwe": label["raw_cwe"],
                "ground_truth_capec": label["ground_truth_capec"],
                "ground_truth_source": label["ground_truth_source"],
                "source_url": label["source_url"],
            })
            record["canonical_issue_key"] = canonical_issue_key(record)
            owasp_records.append(record)
        else:
            inference_records.append(record)

    canonical_groups: dict[str, list[dict[str, Any]]] = {}
    for record in unique_sast:
        canonical_groups.setdefault(record["canonical_issue_key"], []).append(record)
    cross_tool_duplicate_groups = [
        group for group in canonical_groups.values()
        if len({record["tool_name"] for record in group}) > 1
    ]
    cross_tool_duplicate_findings = sum(
        len(group) - 1 for group in cross_tool_duplicate_groups
    )

    datasets = {
        "MITRE_CWE_CAPEC": cwe_records,
        "NIST_NVD_CVE": nvd_records,
        "OWASP_BENCHMARK_PYTHON": owasp_records,
        "REAL_SAST_SCANS": inference_records,
    }
    all_records = []
    split_counts = {}
    group_leakage = {}
    for dataset_name, records in datasets.items():
        splits = group_split_records(records, seed=seed)
        split_counts[dataset_name] = {
            split: len(values) for split, values in splits.items()
        }
        split_groups = {
            split: {
                str(record["split_group_key"])
                for record in values
                if record.get("split_group_key")
            }
            for split, values in splits.items()
        }
        group_leakage[dataset_name] = {
            "train_val": len(
                split_groups.get("train", set())
                & split_groups.get("val", set())
            ),
            "train_test": len(
                split_groups.get("train", set())
                & split_groups.get("test", set())
            ),
            "val_test": len(
                split_groups.get("val", set())
                & split_groups.get("test", set())
            ),
        }
        for split, values in splits.items():
            all_records.extend(
                {
                    **record,
                    "split_type": split,
                    "split_group_key": record.get("split_group_key"),
                }
                for record in values
            )

    connection = get_db_connection(db_path)
    try:
        with connection:
            orphan_review_count = connection.execute(
                """SELECT COUNT(*)
                   FROM mapping_results AS r
                   LEFT JOIN analyst_audit_log AS a ON a.mapping_id = r.mapping_id
                   WHERE NOT EXISTS (
                       SELECT 1 FROM sast_findings AS f
                       WHERE f.finding_id = r.finding_id
                   )
                     AND (
                         r.analyst_status != 'Pending'
                         OR a.audit_id IS NOT NULL
                     )"""
            ).fetchone()[0]
            if orphan_review_count:
                raise RuntimeError(
                    "Orphan mapping results have analyst history; migrate them "
                    "before re-ingesting."
                )
            connection.execute(
                """DELETE FROM mapping_results
                   WHERE NOT EXISTS (
                       SELECT 1 FROM sast_findings AS f
                       WHERE f.finding_id = mapping_results.finding_id
                   )"""
            )
            legacy_review_count = connection.execute(
                """SELECT COUNT(*)
                   FROM sast_findings AS f
                   JOIN mapping_results AS r ON r.finding_id = f.finding_id
                   LEFT JOIN analyst_audit_log AS a ON a.mapping_id = r.mapping_id
                   WHERE f.dataset_name = 'REAL_SAST_SCANS'
                     AND f.project_name IS NULL
                     AND (
                         r.analyst_status != 'Pending'
                         OR a.audit_id IS NOT NULL
                     )"""
            ).fetchone()[0]
            if legacy_review_count:
                raise RuntimeError(
                    "Legacy SAST rows without project provenance have analyst "
                    "review history; migrate them before re-ingesting."
                )
            connection.execute(
                """DELETE FROM mapping_results
                   WHERE finding_id IN (
                       SELECT finding_id FROM sast_findings
                       WHERE dataset_name = 'REAL_SAST_SCANS'
                         AND project_name IS NULL
                   )"""
            )
            connection.execute(
                """DELETE FROM sast_findings
                   WHERE dataset_name = 'REAL_SAST_SCANS'
                     AND project_name IS NULL"""
            )
            connection.executemany(
                """INSERT INTO sast_findings
                   (tool_name, rule_id, file_path, line_number, raw_cwe,
                    message, ground_truth_capec, split_type, dataset_name,
                    finding_id_text, source_url, project_name,
                    canonical_issue_key, ground_truth_source, split_group_key)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(finding_id_text)
                       WHERE finding_id_text IS NOT NULL
                   DO UPDATE SET
                       tool_name = excluded.tool_name,
                       rule_id = excluded.rule_id,
                       file_path = excluded.file_path,
                       line_number = excluded.line_number,
                       raw_cwe = excluded.raw_cwe,
                       message = excluded.message,
                       ground_truth_capec = excluded.ground_truth_capec,
                       split_type = excluded.split_type,
                       dataset_name = excluded.dataset_name,
                       source_url = excluded.source_url,
                       project_name = excluded.project_name,
                       canonical_issue_key = excluded.canonical_issue_key,
                       ground_truth_source = excluded.ground_truth_source,
                       split_group_key = excluded.split_group_key""",
                [
                    (
                        record["tool_name"], record["rule_id"], record["file_path"],
                        record["line_number"], record["raw_cwe"], record["message"],
                        record["ground_truth_capec"], record["split_type"],
                        record["dataset_name"],
                        record.get("finding_id_text") or record.get("finding_id"),
                        record["source_url"], record.get("project_name"),
                        record.get("canonical_issue_key") or canonical_issue_key(record),
                        record.get("ground_truth_source"),
                        record.get("split_group_key"),
                    )
                    for record in all_records
                ],
            )
    finally:
        connection.close()

    return {
        "before": before,
        "after": {
            name: len(records) for name, records in datasets.items()
        },
        "split_counts": split_counts,
        "group_leakage": group_leakage,
        "cross_tool_duplicate_groups": len(cross_tool_duplicate_groups),
        "cross_tool_duplicate_findings": cross_tool_duplicate_findings,
    }


if __name__ == "__main__":
    print("Synthetic mock ingest is disabled; use src.real_datasets and src.pipeline")
