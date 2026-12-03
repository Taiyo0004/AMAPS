"""Select planned Red Team tests for the assessment workflow."""

from contracts.events import AgentEvent


def test_selection_node(state):
    """Convert planned tests to execution entries and record the selection."""
    assessment_id = state["assessment_id"]
    tests = [
        {
            "id": test.id,
            "active": test.active,
            "tool": test.tool,
        }
        for test in state["plan"].tests
    ]
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="test_selector",
        action="selected tests for execution",
        team="red",
    )
    return {"selected_tests": tests, "events": state.get("events", []) + [event]}
