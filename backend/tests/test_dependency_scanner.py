
from unittest.mock import patch

from backend.app.scanners.dependency_scanner import (
    parse_requirements,
    scan_dependencies,
    extract_severity,
    extract_fixed_versions,
    query_osv,
)

def test_exact_version_is_parsed():
    content = "fastapi==0.115.0"

    packages, skipped = parse_requirements(content)

    assert packages == [
        {
            "name": "fastapi",
            "version": "0.115.0",
            "line": 1,
        }
    ]
    assert skipped == []

def test_unpinned_package_is_skipped():
    content = "fastapi\nuvicorn>=0.30"

    packages, skipped = parse_requirements(content)

    assert packages == []
    assert len(skipped) == 2

def test_comments_and_empty_lines_are_ignored():
    content = """
# Backend dependencies

fastapi==0.115.0
"""

    packages, skipped = parse_requirements(content)

    assert len(packages) == 1
    assert packages[0]["name"] == "fastapi"
    assert skipped == []

@patch(
    "backend.app.scanners.dependency_scanner.query_osv",
    return_value=[
        {
            "package": "django",
            "version": "4.2.0",
            "vulnerability_id": "GHSA-test",
            "summary": "Test vulnerability",
            "details": "Test details",
            "severity": [],
            "aliases": [],
            "fixed_versions": ["4.2.10"],
            "modified": None,
            "reference": "https://osv.dev/vulnerability/GHSA-test",
        }
    ],
)
def test_vulnerability_is_returned(mock_query):
    result = scan_dependencies("django==4.2.0")

    assert result["status"] == "completed"
    assert result["total_packages_scanned"] == 1
    assert result["total_vulnerabilities"] == 1
    assert result["findings"][0]["vulnerability_id"] == "GHSA-test"
    assert result["findings"][0]["summary"] == "Test vulnerability"
    assert result["findings"][0]["fixed_versions"] == ["4.2.10"]

@patch(
    "backend.app.scanners.dependency_scanner.query_osv",
    return_value=[],
)
def test_no_vulnerability_is_returned(mock_query):
    result = scan_dependencies("fastapi==0.115.0")

    assert result["status"] == "completed"
    assert result["total_vulnerabilities"] == 0
    assert result["findings"] == []

@patch(
    "backend.app.scanners.dependency_scanner.query_osv",
    side_effect=Exception("OSV API unavailable"),
)
def test_api_failure_returns_error(mock_query):
    result = scan_dependencies("fastapi==0.115.0")

    assert result["status"] == "error"
    assert result["total_vulnerabilities"] == 0
    assert "OSV API unavailable" in result["error"]

def test_invalid_input_returns_error():
    result = scan_dependencies(None)

    assert result["status"] == "error"
    assert result["total_vulnerabilities"] == 0

def test_severity_extraction():
    vulnerability = {
        "severity": [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ]
    }

    result = extract_severity(vulnerability)

    assert len(result) == 1
    assert result[0]["type"] == "CVSS_V3"
    assert result[0]["score"].startswith("CVSS:3.1")

def test_fixed_version_extraction():
    vulnerability = {
        "affected": [
            {
                "package": {
                    "name": "django",
                    "ecosystem": "PyPI",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "4.2.10"},
                        ],
                    }
                ],
            }
        ]
    }

    result = extract_fixed_versions(vulnerability, "django")

    assert result == ["4.2.10"]

def test_fixed_version_ignores_other_packages():
    vulnerability = {
        "affected": [
            {
                "package": {
                    "name": "requests",
                    "ecosystem": "PyPI",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "2.32.0"},
                        ],
                    }
                ],
            }
        ]
    }

    result = extract_fixed_versions(vulnerability, "django")

    assert result == []

@patch(
    "backend.app.scanners.dependency_scanner.fetch_vulnerability_details"
)
@patch(
    "backend.app.scanners.dependency_scanner.urlopen"
)
def test_full_vulnerability_details_are_fetched(
    mock_urlopen,
    mock_fetch_details,
):
    mock_urlopen.return_value.__enter__.return_value.read.return_value = (
        b'{"results":[{"vulns":[{"id":"GHSA-test"}]}]}'
    )

    mock_fetch_details.return_value = {
        "id": "GHSA-test",
        "summary": "Test vulnerability",
        "details": "Complete advisory details",
        "severity": [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ],
        "aliases": ["CVE-2025-12345"],
        "affected": [
            {
                "package": {
                    "name": "django",
                    "ecosystem": "PyPI",
                },
                "ranges": [
                    {
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "4.2.10"},
                        ]
                    }
                ],
            }
        ],
        "modified": "2025-01-01T00:00:00Z",
    }

    findings = query_osv([
        {"name": "django", "version": "4.2.0"}
    ])

    assert len(findings) == 1
    assert findings[0]["summary"] == "Test vulnerability"
    assert findings[0]["details"] == "Complete advisory details"
    assert findings[0]["aliases"] == ["CVE-2025-12345"]
    assert findings[0]["fixed_versions"] == ["4.2.10"]
    mock_fetch_details.assert_called_once_with("GHSA-test")

@patch(
    "backend.app.scanners.dependency_scanner.fetch_vulnerability_details"
)
@patch(
    "backend.app.scanners.dependency_scanner.urlopen"
)
def test_withdrawn_vulnerability_is_ignored(
    mock_urlopen,
    mock_fetch_details,
):
    mock_urlopen.return_value.__enter__.return_value.read.return_value = (
        b'{"results":[{"vulns":[{"id":"GHSA-withdrawn"}]}]}'
    )

    mock_fetch_details.return_value = {
        "id": "GHSA-withdrawn",
        "withdrawn": "2025-01-01T00:00:00Z",
        "summary": "Withdrawn vulnerability",
        "aliases": [],
    }

    findings = query_osv([
        {"name": "django", "version": "4.2.0"}
    ])

    assert findings == []

@patch(
    "backend.app.scanners.dependency_scanner.fetch_vulnerability_details"
)
@patch(
    "backend.app.scanners.dependency_scanner.urlopen"
)
def test_duplicate_aliases_are_deduplicated(
    mock_urlopen,
    mock_fetch_details,
):
    mock_urlopen.return_value.__enter__.return_value.read.return_value = (
        b'{"results":[{"vulns":[{"id":"GHSA-1"},{"id":"PYSEC-1"}]}]}'
    )

    mock_fetch_details.side_effect = [
        {
            "id": "GHSA-1",
            "summary": "Same vulnerability",
            "aliases": ["CVE-2025-12345"],
        },
        {
            "id": "PYSEC-1",
            "summary": "Same vulnerability duplicate",
            "aliases": ["CVE-2025-12345"],
        },
    ]

    findings = query_osv([
        {"name": "django", "version": "4.2.0"}
    ])

    assert len(findings) == 1
    assert findings[0]["vulnerability_id"] == "GHSA-1"

@patch(
    "backend.app.scanners.dependency_scanner.fetch_vulnerability_details"
)
@patch(
    "backend.app.scanners.dependency_scanner.urlopen"
)
def test_failed_advisory_does_not_stop_other_findings(
    mock_urlopen,
    mock_fetch_details,
):
    mock_urlopen.return_value.__enter__.return_value.read.return_value = (
        b'{"results":[{"vulns":[{"id":"GHSA-failed"},{"id":"GHSA-success"}]}]}'
    )

    mock_fetch_details.side_effect = [
        Exception("OSV detail request failed"),
        {
            "id": "GHSA-success",
            "summary": "Successful advisory",
            "details": "Full vulnerability details",
            "aliases": [],
            "affected": [],
        },
    ]

    findings = query_osv([
        {"name": "django", "version": "4.2.0"}
    ])

    assert len(findings) == 2

    failed_finding = next(
        item for item in findings
        if item["vulnerability_id"] == "GHSA-failed"
    )

    successful_finding = next(
        item for item in findings
        if item["vulnerability_id"] == "GHSA-success"
    )

    assert "details_error" in failed_finding
    assert successful_finding["summary"] == "Successful advisory"
    assert "details_error" not in successful_finding