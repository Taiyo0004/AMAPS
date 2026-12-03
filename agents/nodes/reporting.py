"""Assemble the combined Red Team and Blue Team report data."""

from contracts.events import AgentEvent
from contracts.report import ReportData


def reporting_node(state):
    """Build report data from assessment findings and defense records."""
    assessment_id = state["assessment_id"]
    red_findings = state.get("red_findings", [])
    blue_defenses = state.get("blue_defenses", [])
    findings = state.get("findings", [])
    report_data = ReportData(
        assessment_id=assessment_id,
        target=str(state["target"].url),
        findings=findings,
        red_findings=red_findings,
        blue_defenses=blue_defenses,
        executive_summary=(
            f"{len(red_findings)} Red Team finding(s); "
            f"{len(blue_defenses)} Blue Team defense record(s)."
        ),
    )
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="joint_reporter",
        action="assembled Red Team findings and Blue Team defenses",
        team="joint",
    )
    return {
        "report_data": report_data,
        "report_path": None,
        "events": state.get("events", []) + [event],
    }
