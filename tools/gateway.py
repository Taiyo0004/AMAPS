"""Tool Gateway — the ONLY entry point agents use to invoke security tools.

Phase 3-5 TODO:
- Before running any tool, call `check_scope(target_url, action, self.policy)`.
- If blocked, emit a 'blocked' `AgentEvent` via `self.on_event` and raise `ScopeViolationError`.
- If allowed, emit an 'allowed' `AgentEvent` and delegate to the underlying tool.
- Always return typed Pydantic models from `contracts/` (never raw ZAP JSON).
"""

from typing import Any, Callable, Optional

from contracts.events import AgentEvent
from contracts.finding import Evidence, Finding
from contracts.target import ScopeDecision, ScopePolicy


class ScopeViolationError(PermissionError):
    """Raised whenever a tool call fails the scope/policy check."""

    def __init__(self, decision: ScopeDecision) -> None:
        self.decision = decision
        super().__init__(f"Scope violation ({decision.rule_triggered}): {decision.reason}")


EventCallback = Callable[[AgentEvent], None]


class ToolGateway:
    """Facade around Recon, OWASP ZAP, Evidence Capture, and Scoring."""

    def __init__(
        self,
        assessment_id: str,
        policy: ScopePolicy,
        zap_client: Optional[Any] = None,
        evidence_store: Optional[Any] = None,
        on_event: Optional[EventCallback] = None,
    ) -> None:
        self.assessment_id = assessment_id
        self.policy = policy
        self.zap = zap_client
        self.evidence = evidence_store
        self.on_event = on_event

    async def run_playwright_crawl(self, target_url: str, max_pages: int = 25) -> dict[str, Any]:
        """Scope-check and run Playwright crawler."""
        # TODO (Phase 4): Enforce scope, emit event, call tools.recon.crawler.crawl_target
        raise NotImplementedError

    async def run_fingerprint(self, target_url: str) -> dict[str, Any]:
        """Scope-check and run tech fingerprinting."""
        # TODO (Phase 4): Enforce scope, emit event, call tools.recon.fingerprint.fingerprint_target
        raise NotImplementedError

    async def run_zap_spider(self, target_url: str, use_ajax: bool = True) -> list[str]:
        """Scope-check and run ZAP spider / AJAX spider."""
        # TODO (Phase 4): Enforce scope, emit event, call tools.recon.zap_spider.run_zap_spider
        raise NotImplementedError

    async def run_zap_active_scan(
        self,
        target_url: str,
        policy_name: Optional[str] = None,
    ) -> list[Finding]:
        """Scope-check (requires human approval) and run narrow ZAP active scan."""
        # TODO (Phase 5): Enforce scope, emit event, run ZAP active scan, parse alerts into Findings
        raise NotImplementedError

    def save_evidence(
        self,
        finding_id: str,
        tool_name: str,
        request_raw: str = "",
        response_raw: str = "",
        screenshot_bytes: Optional[bytes] = None,
        reproduction_step: Optional[str] = None,
    ) -> Evidence:
        """Persist evidence artifacts to disk and return an `Evidence` contract."""
        # TODO (Phase 5): Delegate to tools.evidence.EvidenceStore
        raise NotImplementedError

    def enrich_finding(self, finding: Finding, cvss_vector: Optional[str] = None) -> Finding:
        """Attach CWE mapping and CVSS v4.0 base score/severity to a confirmed finding."""
        # TODO (Phase 6): Call tools.scoring.cwe_map and tools.scoring.cvss
        raise NotImplementedError
