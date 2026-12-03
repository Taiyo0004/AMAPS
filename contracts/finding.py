"""Vulnerability finding, evidence, and scoring contracts."""

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class FindingStatus(str, Enum):
    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Evidence(BaseModel):
    tool_name: str
    request_raw: str = ""
    response_raw: str = ""
    screenshot_path: Optional[str] = None
    reproduction_step: Optional[str] = None
    captured_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Finding(BaseModel):
    finding_id: str
    title: str
    url: str
    parameter: Optional[str] = None
    owasp_category: Optional[str] = None
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: Optional[str] = None
    severity: Severity = Severity.INFO
    status: FindingStatus = FindingStatus.SUSPECTED
    description: str = ""
    remediation: str = ""
    evidence: Optional[Evidence] = None
    zap_plugin_id: Optional[str] = None
