from pydantic import BaseModel

from .finding import Finding


class ReportData(BaseModel):
    assessment_id: str
    target: str
    findings: list[Finding]
    executive_summary: str
