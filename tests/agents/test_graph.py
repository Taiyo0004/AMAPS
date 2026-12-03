"""Test Red/Blue workflow routing, approvals, retries, and report assembly."""

from agents.graph import build_graph, execution_gate
from contracts.finding import Evidence, Finding, FindingStatus, Severity
from contracts.target import ScopeDecision


def test_mock_graph_runs_allowed_assessment(allowed_target):
    """Run the team subgraphs and confirm their events reach the joint report."""
    app = build_graph()
    assert {"red_team", "blue_team"}.issubset(app.get_graph().nodes)
    initial = {
        "assessment_id": "assessment-001",
        "target": allowed_target,
        "scope": ScopeDecision(allowed=True, reason="Authorized lab target"),
        "events": [],
    }

    final = app.invoke(initial)

    assert final["plan"].assessment_id == "assessment-001"
    assert len(final["events"]) == 7
    assert final["findings"] == []
    assert final["red_findings"] == []
    assert final["blue_defenses"] == []
    assert [event.team for event in final["events"]] == [
        "red",
        "red",
        "red",
        "red",
        "blue",
        "blue",
        "joint",
    ]
    assert final["report_data"].red_findings == []
    assert final["report_data"].blue_defenses == []


def test_mock_graph_stops_blocked_assessment(allowed_target):
    """Stop the workflow before analysis when the target is out of scope."""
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


def test_execution_gate_requires_approval_only_for_active_tests():
    """Allow passive tests but require approval before any active test."""
    state = {
        "scope": ScopeDecision(allowed=True, reason="Authorized lab target"),
        "selected_tests": [{"id": "passive", "active": False}],
    }
    assert execution_gate(state) == "allowed"

    state["selected_tests"] = [{"id": "active", "active": True}]
    assert execution_gate(state) == "blocked"
    state["approvals"] = {"active": "approve"}
    assert execution_gate(state) == "allowed"


def test_verification_retests_weak_evidence_at_most_twice(allowed_target):
    """Limit Blue Team retest requests to two before reporting."""
    app = build_graph()
    initial = {
        "assessment_id": "assessment-retest",
        "target": allowed_target,
        "scope": ScopeDecision(allowed=True, reason="Authorized lab target"),
        "red_findings": [
            Finding(
                id="finding-1",
                title="Unverified mock finding",
                url="http://juice-shop:3000/",
                status=FindingStatus.SUSPECTED,
            )
        ],
        "events": [],
    }

    final = app.invoke(initial)

    assert final["verification_attempts"] == 2
    assert final["verification_retry_requested"] is False
    assert final["findings"] == []
    assert final["blue_defenses"] == []
    assert sum(event.agent == "blue_verifier" for event in final["events"]) == 3
    assert final["report_data"].red_findings[0].status == FindingStatus.SUSPECTED


def test_confirmed_finding_is_included_in_blue_defense_and_report(allowed_target):
    """Use Blue Team confirmation to populate defense and report data."""
    app = build_graph()
    finding = Finding(
        id="finding-confirmed",
        title="Confirmed mock finding",
        url="http://juice-shop:3000/",
        cwe="CWE-79",
        cvss_score=6.1,
        severity=Severity.MEDIUM,
        status=FindingStatus.SUSPECTED,
        evidence=Evidence(
            request="mock request",
            response="mock response",
            tool_name="mock",
            reproduction_step="mock-only",
        ),
        remediation="Apply context-aware output encoding.",
    )
    initial = {
        "assessment_id": "assessment-defense",
        "target": allowed_target,
        "scope": ScopeDecision(allowed=True, reason="Authorized lab target"),
        "red_findings": [finding],
        "verification_results": {"finding-confirmed": "confirmed"},
        "events": [],
    }

    final = app.invoke(initial)

    assert len(final["findings"]) == 1
    assert final["findings"][0].id == finding.id
    assert final["findings"][0].status == FindingStatus.CONFIRMED
    assert final["red_findings"][0].status == FindingStatus.SUSPECTED
    defense = final["blue_defenses"][0]
    assert defense.finding_id == finding.id
    assert defense.cwe == "CWE-79"
    assert defense.cvss_score == 6.1
    assert defense.remediation == "Apply context-aware output encoding."
    assert final["report_data"].red_findings == [finding]
    assert final["report_data"].blue_defenses == final["blue_defenses"]
