"""Build the assessment workflow from separate Red Team and Blue Team subgraphs."""

from langgraph.graph import END, StateGraph

from agents.nodes import (
    analysis_node,
    blue_defense_node,
    planning_node,
    recon_node,
    reporting_node,
    test_selection_node,
    verification_node,
)
from agents.state import AssessmentState


def execution_gate(state: AssessmentState) -> str:
    """Block out-of-scope work and active tests without explicit approval."""
    scope = state.get("scope")
    if not scope or not scope.allowed:
        return "blocked"

    approvals = state.get("approvals", {})
    active_tests = [
        test for test in state.get("selected_tests", []) if test.get("active", False)
    ]
    if any(approvals.get(test["id"]) != "approve" for test in active_tests):
        return "blocked"
    return "allowed"


def verification_route(state: AssessmentState) -> str:
    """Return to the Red Team only when Blue Team requests a bounded retest."""
    if state.get("verification_retry_requested", False):
        return "retest"
    return "complete"


def build_graph():
    """Compile the Red Team, Blue Team, and joint reporting workflow."""
    red_team = StateGraph(AssessmentState)
    red_team.add_node("planner", planning_node)
    red_team.add_node("recon", recon_node)
    red_team.add_node("test_selector", test_selection_node)
    red_team.add_node("analyst", analysis_node)
    red_team.set_entry_point("planner")
    red_team.add_edge("planner", "recon")
    red_team.add_edge("recon", "test_selector")
    red_team.add_conditional_edges(
        "test_selector",
        execution_gate,
        {"allowed": "analyst", "blocked": END},
    )
    red_team.add_edge("analyst", END)

    blue_team = StateGraph(AssessmentState)
    blue_team.add_node("verifier", verification_node)
    blue_team.add_node("defense", blue_defense_node)
    blue_team.set_entry_point("verifier")
    blue_team.add_edge("verifier", "defense")
    blue_team.add_edge("defense", END)

    graph = StateGraph(AssessmentState)
    graph.add_node("red_team", red_team.compile())
    graph.add_node("blue_team", blue_team.compile())
    graph.add_node("joint_reporter", reporting_node)
    graph.set_entry_point("red_team")
    graph.add_conditional_edges(
        "red_team",
        execution_gate,
        {"allowed": "blue_team", "blocked": END},
    )
    graph.add_conditional_edges(
        "blue_team",
        verification_route,
        {"retest": "red_team", "complete": "joint_reporter"},
    )
    graph.add_edge("joint_reporter", END)
    return graph.compile()
