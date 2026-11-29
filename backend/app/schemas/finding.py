
from pydantic import BaseModel, Field


class CodeScanRequest(BaseModel):
    code: str = Field(min_length=1, max_length=100000)
    filename: str = Field(default="main.py", max_length=255)


class VulnerabilityFinding(BaseModel):
    rule_id: str
    title: str
    severity: str
    line: int
    code: str
    recommendation: str


class CodeScanResponse(BaseModel):
    status: str
    filename: str
    total_findings: int
    findings: list[VulnerabilityFinding]
    error: str | None = None
