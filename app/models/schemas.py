from typing import Literal

from pydantic import BaseModel, Field, field_validator


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=1, description="Target URL to scan")
    follow_redirects: bool = True

    @field_validator("url")
    @classmethod
    def validate_url_value(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("A URL is required.")
        return value.strip()


class Finding(BaseModel):
    header: str
    status: Literal["missing", "present", "misconfigured"]
    severity: Literal["informational", "low", "medium", "high", "critical"]
    message: str
    recommendation: str
    example: str | None = None


class ScanResponse(BaseModel):
    scan_id: str
    requested_url: str
    final_url: str
    status_code: int
    response_time_ms: int
    score: int
    grade: str
    findings: list[Finding]
    raw_headers: dict[str, str]
    scanned_at: str
    redirected: bool = False


class HealthResponse(BaseModel):
    status: str
    service: str
