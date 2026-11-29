
import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

OSV_API_URL = "https://api.osv.dev/v1/querybatch"

# Supports package==version requirements.
REQUIREMENT_PATTERN = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]+\])?"
    r"\s*(==|!=|~=|>=|<=|>|<)?\s*"
    r"([A-Za-z0-9][A-Za-z0-9.!+_-]*)?"
)

def parse_requirements(requirements_content: str):
    """Extract exact package versions and identify skipped requirements."""

    packages = []
    skipped = []

    for line_number, raw_line in enumerate(
        requirements_content.splitlines(), start=1
    ):
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        if line.startswith("-"):
            skipped.append({
                "line": line_number,
                "requirement": line,
                "reason": "Requirements options and includes are not supported."
            })
            continue

        line = line.split(";", 1)[0].strip()
        line = line.split("#", 1)[0].strip()

        match = REQUIREMENT_PATTERN.fullmatch(line)

        if not match:
            skipped.append({
                "line": line_number,
                "requirement": line,
                "reason": "Unsupported requirement format."
            })
            continue

        name, operator, version = match.groups()

        if operator == "==" and version and "*" not in version:
            packages.append({
                "name": name,
                "version": version,
                "line": line_number
            })
        else:
            skipped.append({
                "line": line_number,
                "requirement": line,
                "reason": "An exact package version (==) is required."
            })

    return packages, skipped

def query_osv(packages: list[dict]):
    """Query OSV for known vulnerabilities in exact PyPI versions."""

    if not packages:
        return []

    payload = {
        "queries": [
            {
                "package": {
                    "name": package["name"],
                    "ecosystem": "PyPI"
                },
                "version": package["version"]
            }
            for package in packages
        ]
    }

    request = Request(
        OSV_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json"
        },
        method="POST"
    )

    with urlopen(request, timeout=15) as response:
        data = json.loads(response.read().decode("utf-8"))

    results = data.get("results", [])

    if len(results) != len(packages):
        raise ValueError("Unexpected response received from OSV API.")

    findings = []

    for package, result in zip(packages, results):
        for vulnerability in result.get("vulns", []):
            vulnerability_id = vulnerability.get("id")

            if not vulnerability_id:
                continue

            findings.append({
                "package": package["name"],
                "version": package["version"],
                "vulnerability_id": vulnerability_id,
                "modified": vulnerability.get("modified"),
                "reference": (
                    f"https://osv.dev/vulnerability/{vulnerability_id}"
                )
            })

    return findings

def scan_dependencies(requirements_content: str):
    """Scan requirements content against the OSV vulnerability database."""

    if not isinstance(requirements_content, str):
        return {
            "status": "error",
            "total_packages_scanned": 0,
            "total_vulnerabilities": 0,
            "findings": [],
            "skipped": [],
            "error": "Requirements content must be a string."
        }

    packages, skipped = parse_requirements(requirements_content)

    try:
        findings = query_osv(packages)

        return {
            "status": "completed",
            "total_packages_scanned": len(packages),
            "total_vulnerabilities": len(findings),
            "findings": findings,
            "skipped": skipped,
            "error": None
        }

    except (HTTPError, URLError, TimeoutError, ValueError) as exc:
        return {
            "status": "error",
            "total_packages_scanned": 0,
            "total_vulnerabilities": 0,
            "findings": [],
            "skipped": skipped,
            "error": str(exc)
        }

    except Exception as exc:
        return {
            "status": "error",
            "total_packages_scanned": 0,
            "total_vulnerabilities": 0,
            "findings": [],
            "skipped": skipped,
            "error": f"Unexpected scanning error: {exc}"
        }