"""Report generation contract passed to the Reporting agent."""

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from contracts.finding import Finding
from contracts.target import Target


class ReportData(BaseModel):
    assessment_id: str
    target: Target
    executive_summary: str = ""
    findings: list[Finding] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
