
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from backend.app.schemas.finding import (
    CodeScanRequest,
    CodeScanResponse
)

from backend.app.scanners.python_scanner import (
    scan_python_code
)

from backend.app.scanners.dependency_scanner import (
    scan_dependencies
)

router = APIRouter(
    prefix="/api/v1/scans",
    tags=["Security Scanning"]
)


class DependencyScanRequest(BaseModel):
    requirements: str = Field(
        min_length=1,
        max_length=100000
    )


@router.post("/python", response_model=CodeScanResponse)
async def scan_python(request: CodeScanRequest):

    if not request.filename.endswith(".py"):
        raise HTTPException(
            status_code=400,
            detail="Only Python files are supported currently."
        )

    result = scan_python_code(request.code)

    source_lines = request.code.splitlines()
    formatted_findings = []

    for finding in result.get("findings", []):
        line_number = finding.get("line", 1)

        code_line = (
            source_lines[line_number - 1]
            if 1 <= line_number <= len(source_lines)
            else ""
        )

        formatted_findings.append({
            "rule_id": finding["rule_id"],
            "title": finding["name"],
            "severity": finding["severity"],
            "line": line_number,
            "code": code_line,
            "recommendation": finding["recommendation"]
        })

    return {
        "status": result["status"],
        "filename": request.filename,
        "total_findings": len(formatted_findings),
        "findings": formatted_findings,
        "error": result.get("error")
    }


@router.post("/dependencies")
async def scan_project_dependencies(
    request: DependencyScanRequest
):
    result = scan_dependencies(request.requirements)

    if result["status"] == "error":
        raise HTTPException(
            status_code=502,
            detail=result["error"]
        )

    return result
