"""Apply Blue Team verification results and request bounded retests if needed."""

from contracts.events import AgentEvent
from contracts.finding import FindingStatus

MAX_VERIFICATION_RETESTS = 2


def verification_node(state):
    """Accept explicit Blue Team outcomes and flag weak evidence for retesting."""
    assessment_id = state["assessment_id"]
    red_findings = state.get("red_findings", [])
    verification_results = state.get("verification_results", {})
    attempts = state.get("verification_attempts", 0)
    weak_findings = [
        finding
        for finding in red_findings
        if finding.evidence is None or verification_results.get(finding.id) == "retest"
    ]
    retry_requested = bool(weak_findings) and attempts < MAX_VERIFICATION_RETESTS

    if retry_requested:
        feedback = "Blue Team requested a retest because finding evidence is weak."
    elif weak_findings:
        feedback = "Retest limit reached; findings remain unconfirmed."
    else:
        feedback = None

    verified_findings = [
        finding.model_copy(update={"status": FindingStatus(verification_results[finding.id])})
        for finding in red_findings
        if finding.evidence is not None
        and verification_results.get(finding.id) in {"confirmed", "false_positive"}
    ]
    event = AgentEvent(
        assessment_id=assessment_id,
        agent="blue_verifier",
        action="applied Blue Team verification results",
        team="blue",
    )
    return {
        "findings": verified_findings,
        "verification_attempts": attempts + int(retry_requested),
        "verification_retry_requested": retry_requested,
        "verification_feedback": feedback,
        "events": state.get("events", []) + [event],
    }
