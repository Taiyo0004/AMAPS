"""Define structured Blue Team risk and remediation advice for a finding."""

from pydantic import BaseModel, Field

from .finding import Severity


class BlueDefense(BaseModel):
    """Store risk details and suggested defenses linked to one finding."""

    finding_id: str
    cwe: str | None = None
    cvss_score: float | None = None
    severity: Severity
    remediation: str | None = None
    code_patch: str | None = None
    waf_guidance: str | None = None
    security_headers: list[str] = Field(default_factory=list)
