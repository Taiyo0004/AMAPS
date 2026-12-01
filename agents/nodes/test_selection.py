from contracts.events import AgentEvent


def test_selection_node(state):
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
    )
    return {"selected_tests": tests, "events": state.get("events", []) + [event]}
