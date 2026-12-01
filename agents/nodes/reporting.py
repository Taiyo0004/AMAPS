from contracts.events import AgentEvent


def reporting_node(state):
    assessment_id = state["assessment_id"]
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="reporter",
        action="created mock report",
    )
    return {
        "report_path": None,
        "events": state.get("events", []) + [event],
    }
