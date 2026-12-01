from langgraph.graph import END, StateGraph

from agents.nodes import (
    analysis_node,
    planning_node,
    recon_node,
    reporting_node,
    test_selection_node,
    verification_node,
)
from agents.state import AssessmentState


def scope_allowed(state: AssessmentState) -> str:
    if state.get("scope") and state["scope"].allowed:
        return "allowed"
    return "blocked"


def build_graph():
    graph = StateGraph(AssessmentState)

    graph.add_node("planner", planning_node)
    graph.add_node("recon", recon_node)
    graph.add_node("test_selector", test_selection_node)
    graph.add_node("analyst", analysis_node)
    graph.add_node("verifier", verification_node)
    graph.add_node("reporter", reporting_node)

    graph.set_entry_point("planner")
    graph.add_edge("planner", "recon")
    graph.add_edge("recon", "test_selector")
    graph.add_conditional_edges(
        "test_selector",
        scope_allowed,
        {"allowed": "analyst", "blocked": END},
    )
    graph.add_edge("analyst", "verifier")
    graph.add_edge("verifier", "reporter")
    graph.add_edge("reporter", END)

    return graph.compile()
