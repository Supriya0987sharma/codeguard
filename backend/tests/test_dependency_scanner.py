
from unittest.mock import patch

from backend.app.scanners.dependency_scanner import (
    parse_requirements,
    scan_dependencies,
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
