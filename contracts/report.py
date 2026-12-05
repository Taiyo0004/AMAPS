"""Define the combined report data produced by the joint reporting stage."""

from pydantic import BaseModel, Field

from .defense import BlueDefense
from .finding import Finding


class ReportData(BaseModel):
    """Combine confirmed findings, Red Team observations, and Blue defenses."""

    assessment_id: str
    target: str
    findings: list[Finding]
    executive_summary: str
    red_findings: list[Finding] = Field(default_factory=list)
    blue_defenses: list[BlueDefense] = Field(default_factory=list)
