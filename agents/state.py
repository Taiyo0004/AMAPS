from typing import Any, TypedDict

from contracts.events import AgentEvent, ApprovalRequest
from contracts.finding import Finding
from contracts.plan import TestPlan
from contracts.target import ScopeDecision, Target


class AssessmentState(TypedDict, total=False):
    assessment_id: str
    target: Target
    scope: ScopeDecision
    plan: TestPlan
    surface: dict[str, Any]
    selected_tests: list[dict[str, Any]]
    approvals: dict[str, str]
    raw_results: list[dict[str, Any]]
    findings: list[Finding]
    report_path: str | None
    events: list[AgentEvent]
