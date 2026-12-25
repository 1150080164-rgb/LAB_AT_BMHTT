"""Download and normalize the public real-data sources used by DT080."""

from __future__ import annotations

import csv
import hashlib
import importlib.metadata
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

import requests

try:
    from .config import DATA_DIR, DB_PATH
    from .database import get_db_connection, init_db
except ImportError:
    from config import DATA_DIR, DB_PATH
    from database import get_db_connection, init_db


RAW_DIR = DATA_DIR / "raw"
MANIFEST_PATH = DATA_DIR / "manifest.json"
CWE_ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
CWE_ZIP_PATH = RAW_DIR / "cwec_latest.xml.zip"
CWE_XML_PATH = RAW_DIR / "cwec" / "cwec_v5.0.xml"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PATH = RAW_DIR / "nvd_cves.json"
RESTAURANT_ZIP_URL = "https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game/archive/refs/heads/main.zip"
RESTAURANT_ZIP_PATH = RAW_DIR / "damn_restaurant.zip"
BENCHMARK_ZIP_URL = "https://github.com/OWASP-Benchmark/BenchmarkPython/archive/refs/heads/main.zip"
BENCHMARK_ZIP_PATH = RAW_DIR / "owasp_benchmarkpython.zip"
OWASP_EXPECTED_RESULTS_PATH = (
    DATA_DIR / "sources" / "owasp_benchmarkpython"
    / "BenchmarkPython-main" / "expectedresults-0.1.csv"
)


def sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download(url: str, destination: Path, timeout: int = 120) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() and destination.stat().st_size > 0:
        return
    request = Request(url, headers={"User-Agent": "DT080-real-data/1.0"})
    with urlopen(request, timeout=timeout) as response:
        destination.write_bytes(response.read())


def _manifest() -> dict[str, Any]:
    if MANIFEST_PATH.exists():
        try:
            payload = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
            return payload if isinstance(payload, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _record_manifest(
    manifest: dict[str, Any],
    name: str,
    path: Path,
    url: str,
    description: str,
) -> None:
    manifest.setdefault("datasets", {})[name] = {
        "source_url": url,
        "local_path": str(path.relative_to(DATA_DIR)).replace("\\", "/"),
        "downloaded_at": datetime.now(UTC).isoformat(),
        "sha256": sha256(path),
        "description": description,
    }


def download_real_sources() -> dict[str, Any]:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    manifest = _manifest()

    if not CWE_ZIP_PATH.exists():
        _download(CWE_ZIP_URL, CWE_ZIP_PATH)
    if not CWE_XML_PATH.exists():
        with zipfile.ZipFile(CWE_ZIP_PATH) as archive:
            members = [name for name in archive.namelist() if name.lower().endswith(".xml")]
            if not members:
                raise ValueError("CWE ZIP archive contains no XML file")
            target = archive.extract(members[0], RAW_DIR / "cwec")
            extracted = Path(target)
            if extracted != CWE_XML_PATH:
                CWE_XML_PATH.parent.mkdir(parents=True, exist_ok=True)
                extracted.replace(CWE_XML_PATH)

    if not NVD_PATH.exists():
        for attempt in range(4):
            try:
                response = requests.get(
                    NVD_URL,
                    params={"resultsPerPage": 500, "startIndex": 0},
                    timeout=120,
                    headers={"User-Agent": "DT080-research/1.0"},
                )
                response.raise_for_status()
                NVD_PATH.write_bytes(response.content)
                break
            except requests.RequestException:
                if attempt == 3:
                    raise

    if not RESTAURANT_ZIP_PATH.exists():
        _download(RESTAURANT_ZIP_URL, RESTAURANT_ZIP_PATH)
    if not BENCHMARK_ZIP_PATH.exists():
        _download(BENCHMARK_ZIP_URL, BENCHMARK_ZIP_PATH)

    _record_manifest(manifest, "MITRE_CWE_5.0", CWE_XML_PATH, CWE_ZIP_URL, "MITRE CWE catalog XML")
    _record_manifest(manifest, "NIST_NVD_CVE", NVD_PATH, NVD_URL, "NIST NVD CVE API 2.0 page")
    _record_manifest(manifest, "DAMN_RESTAURANT_ZIP", RESTAURANT_ZIP_PATH, RESTAURANT_ZIP_URL, "Public vulnerable Python repository")
    _record_manifest(manifest, "OWASP_BENCHMARK_PYTHON_ZIP", BENCHMARK_ZIP_PATH, BENCHMARK_ZIP_URL, "Public OWASP vulnerable Python benchmark")
    if not MANIFEST_PATH.exists() or "MITRE_CAPEC" not in manifest:
        manifest.setdefault("MITRE_CAPEC", {
            "source_url": "https://capec.mitre.org/data/xml/capec_latest.xml",
            "terms_of_use": "https://www.mitre.org/legal/terms-use",
        })
    MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def refresh_input_manifest() -> dict[str, Any]:
    """Record provenance and SHA-256 for every pipeline input file."""

    manifest = _manifest()
    now = datetime.now(UTC).isoformat()
    source_info = {
        "capec_latest.xml": {
            "source_url": "https://capec.mitre.org/data/xml/capec_latest.xml",
            "license_or_terms": "https://www.mitre.org/legal/terms-use",
            "dataset": "MITRE CAPEC 3.9",
        },
        "cwec_v5.0.xml": {
            "source_url": CWE_ZIP_URL,
            "license_or_terms": "https://www.mitre.org/legal/terms-use",
            "dataset": "MITRE CWE 5.0",
        },
        "nvd_cves.json": {
            "source_url": NVD_URL,
            "license_or_terms": "https://nvd.nist.gov/general/terms-of-use",
            "dataset": "NIST NVD CVE 2.0",
        },
        "damn_restaurant": {
            "source_url": "https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game",
            "license_or_terms": "GPL-3.0",
            "dataset": "Damn Vulnerable RESTaurant API",
        },
        "owasp_benchmarkpython": {
            "source_url": "https://github.com/OWASP-Benchmark/BenchmarkPython",
            "license_or_terms": "GPL-3.0",
            "dataset": "OWASP BenchmarkPython",
            "version": "0.1",
        },
    }

    candidate_paths = [
        DATA_DIR / "capec_latest.xml",
        CWE_XML_PATH,
        NVD_PATH,
        RESTAURANT_ZIP_PATH,
        BENCHMARK_ZIP_PATH,
        OWASP_EXPECTED_RESULTS_PATH,
        *RAW_DIR.glob("bandit_*.json"),
        *RAW_DIR.glob("ruff_*.sarif.json"),
    ]
    input_files = {}
    for path in sorted({item.resolve() for item in candidate_paths if item.exists()}):
        basename = path.name.lower()
        info_key = next(
            (key for key in source_info if key in basename or key == basename),
            "",
        )
        if not info_key:
            if "restaurant" in basename:
                info_key = "damn_restaurant"
            elif (
                "benchmark" in basename
                or basename == "expectedresults-0.1.csv"
            ):
                info_key = "owasp_benchmarkpython"
        source = source_info.get(info_key, {})
        tool = None
        if basename.startswith("bandit_"):
            tool = "Bandit"
        elif basename.startswith("ruff_"):
            tool = "Ruff"
        entry = {
            "sha256": sha256(path),
            "source_url": source.get("source_url", "Derived local scan output"),
            "dataset": source.get("dataset", "SAST scan output"),
            "license_or_terms": source.get(
                "license_or_terms", "Source repository license; see source archive"
            ),
            "tool": tool,
            "created_at": now,
        }
        if source.get("version"):
            entry["version"] = source["version"]
        input_files[str(path.relative_to(DATA_DIR)).replace("\\", "/")] = entry

    def package_version(name: str) -> str:
        try:
            return importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            return "not-installed"

    manifest["manifest_generated_at"] = now
    manifest["input_files"] = input_files
    manifest["tool_versions"] = {
        "Bandit": package_version("bandit"),
        "Ruff": package_version("ruff"),
    }
    manifest["ground_truth_provenance"] = {
    "MITRE_CWE_CAPEC": (
        "Complete CWE-to-CAPEC relationships from MITRE CWE/CAPEC catalogs; "
        "catalog relation consistency, not expert-labeled findings."
    ),
    "NIST_NVD_CVE": (
        "NVD CVE CWE values joined to complete MITRE CWE-to-CAPEC catalog "
        "relationships; derived labels, not expert-labeled CAPEC."
    ),
    "OWASP_BENCHMARK_PYTHON": (
        "OWASP BenchmarkPython expectedresults-0.1.csv vulnerability/CWE "
        "labels joined to scanner findings by BenchmarkTest ID; CAPEC set "
        "derived from MITRE catalog relationships."
    ),
    }
    MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def parse_cwe_records(db_path: str | Path = DB_PATH) -> list[dict[str, str]]:
    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        valid = {
            str(row["capec_id"]): str(row["related_cwes"] or "[]")
            for row in connection.execute(
                "SELECT capec_id, related_cwes FROM capec_patterns"
            )
        }
        valid_cwes = set()
        for value in valid.values():
            try:
                valid_cwes.update(str(item).upper() for item in json.loads(value))
            except json.JSONDecodeError:
                pass
    finally:
        connection.close()

    root = ET.parse(CWE_XML_PATH).getroot()
    records = []
    for weakness in root.iter():
        if weakness.tag.rsplit("}", 1)[-1] != "Weakness":
            continue
        cwe_id = f"CWE-{weakness.attrib.get('ID', '').strip()}"
        if cwe_id not in valid_cwes:
            continue
        parts = []
        for name in ("Description", "Extended_Description"):
            node = next(
                (item for item in weakness.iter() if item.tag.rsplit("}", 1)[-1] == name),
                None,
            )
            if node is not None:
                parts.append(re.sub(r"\s+", " ", " ".join(node.itertext())).strip())
        attack_ids = []
        for node in weakness.iter():
            if node.tag.rsplit("}", 1)[-1] == "Related_Attack_Pattern":
                capec_id = node.attrib.get("CAPEC_ID")
                attack_ids.append(f"CAPEC-{capec_id}" if capec_id else "")
        examples = []
        for node in weakness.iter():
            if node.tag.rsplit("}", 1)[-1] in {
                "Observed_Example", "Demonstrative_Example"
            }:
                text = re.sub(r"\s+", " ", " ".join(node.itertext())).strip()
                if text:
                    examples.append(text)
        attack_ids = [
            capec_id for capec_id in dict.fromkeys(attack_ids)
            if capec_id in valid
        ]
        if not attack_ids:
            continue
        records.append({
            "finding_id": f"CWE:{cwe_id}",
            "dataset_name": "MITRE_CWE_CAPEC",
            "tool_name": "MITRE-CWE",
            "rule_id": cwe_id,
            "file_path": "mitre/cwe.xml",
            "line_number": 0,
            "raw_cwe": cwe_id,
            "message": " ".join(parts + examples[:3]),
            "ground_truth_capec": "|".join(attack_ids),
            "source_url": CWE_ZIP_URL,
            "ground_truth_source": "MITRE_CWE_CAPEC_CATALOG_RELATION",
        })
    return records


def parse_nvd_records(db_path: str | Path = DB_PATH, limit: int = 500) -> list[dict[str, str]]:
    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        rows = connection.execute(
            "SELECT capec_id, related_cwes FROM capec_patterns ORDER BY capec_id"
        ).fetchall()
    finally:
        connection.close()
    cwe_to_capec: dict[str, list[str]] = {}
    for row in rows:
        try:
            cwes = json.loads(row["related_cwes"] or "[]")
        except json.JSONDecodeError:
            cwes = []
        for cwe in cwes:
            cwe_to_capec.setdefault(str(cwe).upper(), []).append(str(row["capec_id"]))

    payload = json.loads(NVD_PATH.read_text(encoding="utf-8"))
    records = []
    for item in payload.get("vulnerabilities", []):
        cve = item["cve"]
        cve_id = str(cve["id"])
        descriptions = [
            description["value"]
            for description in cve.get("descriptions", [])
            if description.get("lang") == "en" and description.get("value")
        ]
        if not descriptions:
            continue
        cwes = []
        for weakness in cve.get("weaknesses", []):
            for description in weakness.get("description", []):
                value = str(description.get("value", "")).strip()
                match = re.search(r"CWE[- ](\d+)", value, re.IGNORECASE)
                if match:
                    cwe = f"CWE-{match.group(1)}"
                    if cwe in cwe_to_capec:
                        cwes.append(cwe)
        cwes = list(dict.fromkeys(cwes))
        if not cwes:
            continue
        capecs = list(dict.fromkeys(
            capec
            for cwe in cwes
            for capec in cwe_to_capec[cwe]
        ))
        if not capecs:
            continue
        records.append({
            "finding_id": f"CVE:{cve_id}",
            "dataset_name": "NIST_NVD_CVE",
            "tool_name": "NIST-NVD",
            "rule_id": cve_id,
            "file_path": "nvd/cve.json",
            "line_number": 0,
            "raw_cwe": "|".join(cwes),
            "message": descriptions[0],
            "ground_truth_capec": "|".join(capecs),
            "source_url": NVD_URL,
            "ground_truth_source": "NVD_CWE_PLUS_MITRE_CAPEC_RELATION",
        })
        if len(records) >= limit:
            break
    return records


def load_owasp_expected_results(
    db_path: str | Path = DB_PATH,
    expected_path: str | Path = OWASP_EXPECTED_RESULTS_PATH,
) -> dict[str, dict[str, Any]]:
    """Load official OWASP test labels and derive complete MITRE CAPEC sets."""

    path = Path(expected_path)
    if not path.is_file():
        raise FileNotFoundError(f"OWASP expected results not found: {path}")
    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        rows = connection.execute(
            "SELECT capec_id, related_cwes FROM capec_patterns ORDER BY capec_id"
        ).fetchall()
    finally:
        connection.close()

    cwe_to_capecs: dict[str, list[str]] = {}
    for row in rows:
        try:
            related = json.loads(row["related_cwes"] or "[]")
        except json.JSONDecodeError:
            related = []
        for value in related:
            match = re.search(r"(?:CWE[-_: ]*)?(\d+)", str(value), re.IGNORECASE)
            if match:
                cwe_to_capecs.setdefault(
                    f"CWE-{match.group(1)}", []
                ).append(str(row["capec_id"]))

    labels: dict[str, dict[str, Any]] = {}
    required = {"test name", "real vulnerability", "cwe"}
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle)
            header = next(reader, None)
            normalized_header = [
                value.strip().lstrip("#").strip().casefold()
                for value in (header or [])
            ]
            if not required.issubset(normalized_header):
                raise ValueError(
                    "OWASP expected results must include test name, "
                    "real vulnerability, and cwe columns"
                )
            for line_number, values in enumerate(reader, start=2):
                row = dict(zip(normalized_header, values))
                test_name = str(row.get("test name") or "").strip()
                if not re.fullmatch(r"BenchmarkTest\d+", test_name):
                    raise ValueError(
                        f"Invalid OWASP test name at line {line_number}: {test_name!r}"
                    )
                cwe_value = str(row.get("cwe") or "").strip()
                cwe_match = re.search(r"(?:CWE[-_: ]*)?(\d+)", cwe_value, re.IGNORECASE)
                raw_cwe = f"CWE-{cwe_match.group(1)}" if cwe_match else ""
                vulnerable = str(row.get("real vulnerability") or "").strip().lower()
                capecs = cwe_to_capecs.get(raw_cwe, []) if raw_cwe else []
                labels[test_name.casefold()] = {
                    "benchmark_test_id": test_name,
                    "real_vulnerability": vulnerable in {"true", "1", "yes"},
                    "raw_cwe": raw_cwe,
                    "ground_truth_capec": "|".join(dict.fromkeys(capecs)),
                    "ground_truth_source": "OWASP_EXPECTED_CWE_PLUS_MITRE_CAPEC",
                    "source_url": (
                        "https://github.com/OWASP-Benchmark/BenchmarkPython/"
                        "blob/main/expectedresults-0.1.csv"
                    ),
                }
    except (OSError, UnicodeError, csv.Error) as exc:
        raise ValueError(f"Unable to read OWASP expected results '{path}': {exc}") from exc
    if not labels:
        raise ValueError(f"OWASP expected results contain no test labels: {path}")
    return labels
