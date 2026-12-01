from contracts.events import AgentEvent


def analysis_node(state):
    assessment_id = state["assessment_id"]
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="analyst",
        action="analyzed mock tool output",
    )
    return {"raw_results": [], "events": state.get("events", []) + [event]}
