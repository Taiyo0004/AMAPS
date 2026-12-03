"""Represent the mock Red Team reconnaissance stage."""

from contracts.events import AgentEvent


def recon_node(state):
    """Return an empty mock lab surface and record the reconnaissance event."""
    assessment_id = state["assessment_id"]
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="recon",
        action="collected mock lab surface",
        team="red",
    )
    return {
        "surface": {"hosts": [], "endpoints": [], "forms": [], "technologies": []},
        "events": state.get("events", []) + [event],
    }
