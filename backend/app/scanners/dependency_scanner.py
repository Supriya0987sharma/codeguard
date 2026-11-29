

import json
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

OSV_API_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"

REQUIREMENT_PATTERN = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]+\])?"
    r"\s*(==|!=|~=|>=|<=|>|<)?\s*"
    r"([A-Za-z0-9][A-Za-z0-9.!+_-]*)?"
)

def parse_requirements(requirements_content: str):
    packages = []
    skipped = []

    for line_number, raw_line in enumerate(
        requirements_content.splitlines(), start=1
    ):
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        line = line.split("#", 1)[0].strip()
        match = REQUIREMENT_PATTERN.match(line)

        if not match:
            skipped.append({
                "line": line_number,
                "requirement": raw_line,
                "reason": "Unsupported requirement format"
            })
            continue

        package_name, operator, version = match.groups()

        if operator == "==" and version:
            packages.append({
                "name": package_name,
                "version": version,
                "line": line_number
            })
        else:
            skipped.append({
                "line": line_number,
                "requirement": raw_line,
                "reason": (
                    "Only exact pinned versions "
                    "(package==version) are supported"
                )
            })

    return packages, skipped

def extract_severity(vulnerability: dict):
    severity_entries = vulnerability.get("severity", [])

    if not isinstance(severity_entries, list):
        return []

    extracted = []

    for entry in severity_entries:
        if not isinstance(entry, dict):
            continue

        extracted.append({
            "type": entry.get("type"),
            "score": entry.get("score")
        })

    return extracted

def extract_fixed_versions(vulnerability: dict, package_name: str):
    fixed_versions = set()

    for affected in vulnerability.get("affected", []):
        package = affected.get("package", {})

        if (
            package.get("name", "").lower() != package_name.lower()
            or package.get("ecosystem") != "PyPI"
        ):
            continue

        for version_range in affected.get("ranges", []):
            for event in version_range.get("events", []):
                fixed = event.get("fixed")

                if fixed:
                    fixed_versions.add(fixed)

    return sorted(fixed_versions)

def fetch_vulnerability_details(vulnerability_id: str):
    url = OSV_VULN_URL + quote(vulnerability_id, safe="")

    request = Request(
        url,
        headers={"User-Agent": "CodeGuard/1.0"}
    )

    with urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))

def build_finding(package: dict, vulnerability: dict):
    vulnerability_id = vulnerability.get("id")

    return {
        "package": package["name"],
        "version": package["version"],
        "vulnerability_id": vulnerability_id,
        "summary": vulnerability.get("summary"),
        "details": vulnerability.get("details"),
        "severity": extract_severity(vulnerability),
        "aliases": vulnerability.get("aliases", []),
        "fixed_versions": extract_fixed_versions(
            vulnerability, package["name"]
        ),
        "modified": vulnerability.get("modified"),
        "reference": (
            f"https://osv.dev/vulnerability/{vulnerability_id}"
            if vulnerability_id else None
        )
    }

def safely_fetch_details(vulnerability_id: str):
    """Fetch one advisory without interrupting the complete scan."""

    try:
        details = fetch_vulnerability_details(vulnerability_id)

        if not isinstance(details, dict):
            raise ValueError("Invalid advisory response from OSV")

        return details, None

    except Exception as error:
        return None, str(error)

def query_osv(packages: list[dict]):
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
            "User-Agent": "CodeGuard/1.0"
        },
        method="POST"
    )

    with urlopen(request, timeout=30) as response:
        batch_data = json.loads(response.read().decode("utf-8"))

    results = batch_data.get("results", [])

    if not isinstance(results, list):
        raise ValueError("Invalid querybatch response from OSV")

    findings = []
    seen_advisories = set()

    for index, package in enumerate(packages):
        if index >= len(results):
            continue

        vulnerability_stubs = results[index].get("vulns", [])

        if not isinstance(vulnerability_stubs, list):
            continue

        vulnerability_stubs = [
            stub for stub in vulnerability_stubs
            if isinstance(stub, dict) and stub.get("id")
        ]

        with ThreadPoolExecutor(max_workers=6) as executor:
            detail_results = list(
                executor.map(
                    safely_fetch_details,
                    [stub["id"] for stub in vulnerability_stubs]
                )
            )

        package_key = (
            package["name"].lower(),
            package["version"]
        )

        for stub, (vulnerability, error) in zip(
            vulnerability_stubs, detail_results
        ):
            if error:
                finding = build_finding(package, stub)
                finding["details_error"] = error
            else:
                if vulnerability.get("withdrawn"):
                    continue

                finding = build_finding(package, vulnerability)

            vulnerability_id = finding.get("vulnerability_id")
            aliases = finding.get("aliases", [])

            identifiers = {
                identifier
                for identifier in [vulnerability_id, *aliases]
                if identifier
            }

            already_seen = any(
                (package_key, identifier) in seen_advisories
                for identifier in identifiers
            )

            if already_seen:
                continue

            for identifier in identifiers:
                seen_advisories.add((package_key, identifier))

            findings.append(finding)

    return findings

def scan_dependencies(requirements_content: str):
    if (
        not isinstance(requirements_content, str)
        or not requirements_content.strip()
    ):
        return {
            "status": "error",
            "total_packages_scanned": 0,
            "total_vulnerabilities": 0,
            "findings": [],
            "skipped": [],
            "error": "Requirements content cannot be empty"
        }

    packages, skipped = parse_requirements(requirements_content)

    if not packages:
        return {
            "status": "error",
            "total_packages_scanned": 0,
            "total_vulnerabilities": 0,
            "findings": [],
            "skipped": skipped,
            "error": "No supported pinned dependencies found"
        }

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

    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as error:
        return {
            "status": "error",
            "total_packages_scanned": len(packages),
            "total_vulnerabilities": 0,
            "findings": [],
            "skipped": skipped,
            "error": str(error)
        }

    except Exception as error:
        return {
            "status": "error",
            "total_packages_scanned": len(packages),
            "total_vulnerabilities": 0,
            "findings": [],
            "skipped": skipped,
            "error": str(error)
        }