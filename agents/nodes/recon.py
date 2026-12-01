from contracts.events import AgentEvent


def recon_node(state):
    assessment_id = state["assessment_id"]
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="recon",
        action="collected mock lab surface",
    )
    return {
        "surface": {"hosts": [], "endpoints": [], "forms": [], "technologies": []},
        "events": state.get("events", []) + [event],
    }
