from contracts.events import AgentEvent
from contracts.plan import PlannedTest, TestPlan


def planning_node(state):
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
    )
    return {"plan": plan, "events": state.get("events", []) + [event]}
