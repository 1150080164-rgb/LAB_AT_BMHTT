import json
import time
from pathlib import Path

import requests


CWES = [
    "CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-502",
    "CWE-798", "CWE-327", "CWE-287", "CWE-400", "CWE-94",
    "CWE-20", "CWE-611", "CWE-918", "CWE-352", "CWE-601",
]
ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "data" / "raw" / "nvd_cves.json"


def main() -> None:
    session = requests.Session()
    session.headers.update({"User-Agent": "DT080-research/1.0"})
    vulnerabilities = []
    seen = set()
    for cwe in CWES:
        if len(vulnerabilities) >= 500:
            break
        for attempt in range(3):
            try:
                response = session.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={"cweId": cwe, "resultsPerPage": 500, "startIndex": 0},
                    timeout=120,
                )
                response.raise_for_status()
                payload = response.json()
                break
            except requests.RequestException:
                if attempt == 2:
                    raise
                time.sleep(5)
        for item in payload.get("vulnerabilities", []):
            cve_id = item["cve"]["id"]
            if cve_id not in seen:
                seen.add(cve_id)
                vulnerabilities.append(item)
                if len(vulnerabilities) >= 500:
                    break
        time.sleep(1)
    OUTPUT.write_text(
        json.dumps({
            "format": "NVD_CVE",
            "version": "2.0",
            "resultsPerPage": len(vulnerabilities),
            "startIndex": 0,
            "totalResults": len(vulnerabilities),
            "vulnerabilities": vulnerabilities,
        }, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"NVD merged unique CVEs: {len(vulnerabilities)}")


if __name__ == "__main__":
    main()
