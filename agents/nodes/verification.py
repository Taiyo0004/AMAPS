from contracts.events import AgentEvent


def verification_node(state):
    assessment_id = state["assessment_id"]
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="verifier",
        action="verified mock findings",
    )
    return {"findings": [], "events": state.get("events", []) + [event]}
