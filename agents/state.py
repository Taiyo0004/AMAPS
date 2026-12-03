"""Define the shared typed state passed between assessment workflow nodes."""

from typing import Any, TypedDict

from contracts.defense import BlueDefense
from contracts.events import AgentEvent
from contracts.finding import Finding
from contracts.plan import TestPlan
from contracts.report import ReportData
from contracts.target import ScopeDecision, Target


class AssessmentState(TypedDict, total=False):
    """Carry target, scope, Red/Blue results, approvals, and report data."""

    assessment_id: str
    target: Target
    scope: ScopeDecision
    plan: TestPlan
    surface: dict[str, Any]
    selected_tests: list[dict[str, Any]]
    approvals: dict[str, str]
    raw_results: list[dict[str, Any]]
    red_findings: list[Finding]
    blue_defenses: list[BlueDefense]
    findings: list[Finding]
    verification_results: dict[str, str]
    verification_attempts: int
    verification_retry_requested: bool
    verification_feedback: str | None
    report_data: ReportData
    report_path: str | None
    events: list[AgentEvent]
