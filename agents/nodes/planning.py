"""Create the initial Red Team test plan for an assessment."""

from contracts.events import AgentEvent
from contracts.plan import PlannedTest, TestPlan


def planning_node(state):
    """Build the default passive-reconnaissance plan and record the event."""
    assessment_id = state["assessment_id"]
    plan = TestPlan(
        assessment_id=assessment_id,
        tests=[
            PlannedTest(
                id="passive-recon",
                owasp_category="OWASP Top 10 - Reconnaissance",
                tool="gateway.recon",
                active=False,
            )
        ],
    )
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="planner",
        action="created initial test plan",
        team="red",
    )
    return {"plan": plan, "events": state.get("events", []) + [event]}
