"""Provide the mock Red Team analysis stage for tool results and findings."""

from contracts.events import AgentEvent


def analysis_node(state):
    """Preserve mock results and Red Team findings while recording activity."""
    assessment_id = state["assessment_id"]
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="red_analyst",
        action="analyzed mock tool output",
        team="red",
    )
    return {
        "raw_results": state.get("raw_results", []),
        "red_findings": state.get("red_findings", []),
        "events": state.get("events", []) + [event],
    }
