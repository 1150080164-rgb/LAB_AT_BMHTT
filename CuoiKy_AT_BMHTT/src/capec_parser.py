"""Download, parse, and persist the MITRE CAPEC attack-pattern catalog."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from urllib.request import Request, urlopen

try:
    from .database import DEFAULT_DB_PATH, get_db_connection, init_db
except ImportError:  # Supports executing this module directly from src/.
    from database import DEFAULT_DB_PATH, get_db_connection, init_db


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_XML_PATH = PROJECT_ROOT / "data" / "capec_latest.xml"
DEFAULT_MANIFEST_PATH = PROJECT_ROOT / "data" / "manifest.json"
CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
MITRE_TERMS_OF_USE = "https://www.mitre.org/legal/terms-use"
DOWNLOAD_TIMEOUT_SECONDS = 60


def _text(element: ET.Element | None) -> str:
    """Return normalized text from an XML element, including nested markup."""

    if element is None:
        return ""
    return re.sub(r"\s+", " ", " ".join(element.itertext())).strip()


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(element: ET.Element, name: str) -> Iterable[ET.Element]:
    return (child for child in element.iter() if _local_name(child.tag) == name)


def _first_child(element: ET.Element, name: str) -> ET.Element | None:
    return next(_children(element, name), None)


def _is_deprecated(pattern: ET.Element) -> bool:
    status = pattern.attrib.get("Status", pattern.attrib.get("status", ""))
    return status.strip().casefold() == "deprecated"


def parse_capec_xml(xml_path: str | Path) -> list[dict[str, str]]:
    """Parse non-deprecated CAPEC attack patterns from an XML file."""

    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ValueError(f"Unable to parse CAPEC XML '{xml_path}': {exc}") from exc

    patterns: list[dict[str, str]] = []
    for pattern in _children(root, "Attack_Pattern"):
        if _is_deprecated(pattern):
            continue

        raw_capec_id = pattern.attrib.get("ID", pattern.attrib.get("id", "")).strip()
        capec_id = (
            raw_capec_id
            if raw_capec_id.upper().startswith("CAPEC-")
            else f"CAPEC-{raw_capec_id}"
        )
        name = (
            pattern.attrib.get("Name", pattern.attrib.get("name", "")).strip()
            or _text(_first_child(pattern, "Name"))
        )
        if not capec_id or not name:
            raise ValueError(
                "CAPEC XML contains an Attack_Pattern without ID or Name"
            )

        description = _text(_first_child(pattern, "Description"))
        mitigation_nodes = list(_children(pattern, "Mitigation"))
        if not mitigation_nodes:
            mitigation_nodes = list(_children(pattern, "Remediation"))
        mitigations = [
            _text(mitigation)
            for mitigation in mitigation_nodes
            if _text(mitigation)
        ]
        related_cwes = []
        for weakness in _children(pattern, "Related_Weakness"):
            cwe_id = weakness.attrib.get(
                "CWE_ID",
                weakness.attrib.get("cwe_id", _text(weakness)),
            ).strip()
            if cwe_id and not cwe_id.upper().startswith("CWE-"):
                cwe_id = f"CWE-{cwe_id}"
            if cwe_id and cwe_id not in related_cwes:
                related_cwes.append(cwe_id)

        patterns.append(
            {
                "capec_id": capec_id,
                "name": name,
                "description": description,
                "mitigations": "\n\n".join(mitigations),
                "related_cwes": json.dumps(related_cwes),
            }
        )

    if not patterns:
        raise ValueError("CAPEC XML contains no non-deprecated Attack_Pattern records")
    return patterns


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _catalog_version(xml_path: Path) -> str:
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ValueError(f"Unable to read CAPEC catalog version: {exc}") from exc
    return (
        root.attrib.get("Version")
        or root.attrib.get("version")
        or root.attrib.get("xmlns:version")
        or "unknown"
    )


def download_capec(
    xml_path: str | Path = DEFAULT_XML_PATH,
    manifest_path: str | Path = DEFAULT_MANIFEST_PATH,
    url: str = CAPEC_URL,
) -> dict[str, str]:
    """Download CAPEC XML atomically and write its reproducibility manifest."""

    destination = Path(xml_path)
    manifest = Path(manifest_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    manifest.parent.mkdir(parents=True, exist_ok=True)

    request = Request(url, headers={"User-Agent": "DT080-CAPEC-Parser/1.0"})
    with tempfile.NamedTemporaryFile(
        mode="wb", dir=destination.parent, prefix=".capec-", delete=False
    ) as temporary:
        temporary_path = Path(temporary.name)
        try:
            with urlopen(request, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
                while chunk := response.read(1024 * 1024):
                    temporary.write(chunk)
            temporary.flush()
        except OSError as exc:
            temporary_path.unlink(missing_ok=True)
            raise RuntimeError(f"Unable to download CAPEC XML from {url}: {exc}") from exc

    temporary_path.replace(destination)
    metadata = {
        "source_url": url,
        "version": _catalog_version(destination),
        "downloaded_at": datetime.now(UTC).isoformat(),
        "sha256": _sha256(destination),
        "terms_of_use": MITRE_TERMS_OF_USE,
    }
    manifest.write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return metadata


def load_capec_patterns(
    xml_path: str | Path = DEFAULT_XML_PATH,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Parse CAPEC XML and replace the database CAPEC dictionary."""

    patterns = parse_capec_xml(xml_path)
    init_db(db_path)
    connection = get_db_connection(db_path)
    try:
        with connection:
            connection.execute("DELETE FROM capec_patterns")
            connection.executemany(
                """
                INSERT INTO capec_patterns
                    (capec_id, name, description, mitigations, related_cwes)
                VALUES
                    (:capec_id, :name, :description, :mitigations, :related_cwes)
                """,
                patterns,
            )
    finally:
        connection.close()
    return len(patterns)


def update_capec_data(
    xml_path: str | Path = DEFAULT_XML_PATH,
    manifest_path: str | Path = DEFAULT_MANIFEST_PATH,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> int:
    """Download CAPEC, create its manifest, parse it, and populate SQLite."""

    download_capec(xml_path, manifest_path)
    return load_capec_patterns(xml_path, db_path)


if __name__ == "__main__":
    count = update_capec_data()
    print(f"Loaded {count} CAPEC attack patterns.")
