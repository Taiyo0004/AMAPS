"""Define finding status, severity, evidence, and vulnerability data contracts."""

from enum import Enum

from pydantic import BaseModel


class FindingStatus(str, Enum):
    """Track whether a finding is suspected, confirmed, or a false positive."""

    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"


class Severity(str, Enum):
    """Represent the qualitative severity assigned to a finding."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Evidence(BaseModel):
    """Store the request, response, and reproduction details for a finding."""

    request: str
    response: str
    screenshot_path: str | None = None
    tool_name: str
    reproduction_step: str


class Finding(BaseModel):
    """Represent a vulnerability candidate and its verification/remediation data."""

    id: str
    title: str
    url: str
    parameter: str | None = None
    cwe: str | None = None
    cvss_score: float | None = None
    severity: Severity = Severity.NONE
    status: FindingStatus = FindingStatus.SUSPECTED
    evidence: Evidence | None = None
    verification_reason: str | None = None
    remediation: str | None = None
