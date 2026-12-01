from agents.graph import build_graph
from contracts.target import ScopeDecision


def test_mock_graph_runs_allowed_assessment(allowed_target):
    app = build_graph()
    initial = {
        "assessment_id": "assessment-001",
        "target": allowed_target,
        "scope": ScopeDecision(allowed=True, reason="Authorized lab target"),
        "events": [],
    }

    final = app.invoke(initial)

    assert final["plan"].assessment_id == "assessment-001"
    assert len(final["events"]) == 6
    assert final["findings"] == []


def test_mock_graph_stops_blocked_assessment(allowed_target):
    app = build_graph()
    initial = {
        "assessment_id": "assessment-blocked",
        "target": allowed_target,
        "scope": ScopeDecision(allowed=False, reason="Host is outside scope"),
        "events": [],
    }

    final = app.invoke(initial)

    assert final["assessment_id"] == "assessment-blocked"
    assert "findings" not in final
