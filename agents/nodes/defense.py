"""Create Blue Team defense records from findings verified by the Blue Team."""

from agents.state import AssessmentState
from contracts.defense import BlueDefense
from contracts.events import AgentEvent
from contracts.finding import Finding, FindingStatus


def blue_defense_node(state: AssessmentState) -> dict:
    """Copy risk and remediation details from confirmed findings into defenses."""
    assessment_id = state["assessment_id"]
    findings: list[Finding] = state.get("findings", [])
    defenses = [
        BlueDefense(
            finding_id=finding.id,
            cwe=finding.cwe,
            cvss_score=finding.cvss_score,
            severity=finding.severity,
            remediation=finding.remediation,
        )
        for finding in findings
        if finding.status == FindingStatus.CONFIRMED
    ]
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="blue_risk_and_remediation",
        action="prepared defense records from verified findings",
        team="blue",
    )
    return {
        "blue_defenses": defenses,
        "events": state.get("events", []) + [event],
    }
