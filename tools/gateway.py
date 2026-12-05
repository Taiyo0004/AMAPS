"""Tool Gateway — the ONLY entry point agents use to invoke security tools.

Aligned with the shared `contracts/` models from Abhishek's Red/Blue workflow:
1. Scope check (`check_scope`) — raises `ScopeViolationError` if blocked.
2. Audit event emission (`_emit`) — emits team-labelled `AgentEvent` via `on_event`.
3. Tool execution — delegates to recon, ZAP, evidence, or scoring modules and
   returns typed Pydantic models from `contracts/`.
"""

import os
from typing import Any, Callable, Literal, Optional, Sequence

from contracts.events import AgentEvent
from contracts.finding import Evidence, Finding
from contracts.target import ScopeDecision, ScopePolicy
from tools.evidence import EvidenceStore
from tools.recon.crawler import crawl_target
from tools.recon.fingerprint import fingerprint_target
from tools.recon.zap_spider import run_zap_spider
from tools.scope import DEFAULT_LAB_PORTS, check_scope
from tools.scoring.cvss import score_finding
from tools.scoring.cwe_map import map_finding_cwe
from tools.zap.client import ZapClient
from tools.zap.parser import parse_zap_alerts


class ScopeViolationError(PermissionError):
    """Raised whenever a tool call fails the scope/policy check."""

    def __init__(self, decision: ScopeDecision) -> None:
        self.decision = decision
        super().__init__(f"Scope violation: {decision.reason}")


EventCallback = Callable[[AgentEvent], None]
TeamLabel = Literal["red", "blue", "joint"]


class ToolGateway:
    """Single-entry facade around Recon, OWASP ZAP, Evidence Capture, and Scoring."""

    def __init__(
        self,
        assessment_id: str,
        policy: ScopePolicy,
        *,
        allowed_ports: Optional[Sequence[int]] = DEFAULT_LAB_PORTS,
        allow_active_scans: bool = False,
        zap_client: Optional[ZapClient] = None,
        evidence_store: Optional[EvidenceStore] = None,
        on_event: Optional[EventCallback] = None,
    ) -> None:
        self.assessment_id = assessment_id
        self.policy = policy
        self.allowed_ports = allowed_ports
        self.allow_active_scans = allow_active_scans
        self.zap = zap_client or ZapClient(
            base_url=os.getenv("ZAP_URL", "http://localhost:8080"),
            api_key=os.getenv("ZAP_API_KEY", "change-me-in-env"),
        )
        self.evidence = evidence_store or EvidenceStore(
            base_dir=os.getenv("EVIDENCE_DIR", "./data/evidence"),
        )
        self.on_event = on_event

    def _emit(self, action: str, team: TeamLabel = "red") -> None:
        """Send an `AgentEvent` to the audit log callback (if one was provided)."""
        if self.on_event is None:
            return
        event = AgentEvent(
            assessment_id=self.assessment_id,
            agent="tool_gateway",
            action=action,
            team=team,
        )
        self.on_event(event)

    def _enforce(self, target_url: str, action: str, team: TeamLabel = "red") -> ScopeDecision:
        """Run `check_scope()`, log the decision, and block if not allowed."""
        decision = check_scope(
            target_url=target_url,
            action=action,
            policy=self.policy,
            allowed_ports=self.allowed_ports,
            allow_active_scans=self.allow_active_scans,
        )
        if not decision.allowed:
            self._emit(action=f"blocked:{action} ({decision.reason})", team=team)
            raise ScopeViolationError(decision)

        self._emit(action=f"allowed:{action} ({target_url})", team=team)
        return decision

    # ------------------------------------------------------------------
    # Passive Recon Tools (Red Team — no human approval required)
    # ------------------------------------------------------------------
    async def run_fingerprint(self, target_url: str) -> dict[str, Any]:
        """Inspect HTTP headers and response metadata to detect tech stack."""
        self._enforce(target_url, action="fingerprint", team="red")
        return await fingerprint_target(target_url)

    async def run_playwright_crawl(self, target_url: str, max_pages: int = 25) -> dict[str, Any]:
        """Crawl target with Playwright and return discovered pages, forms, and inputs."""
        self._enforce(target_url, action="playwright_crawl", team="red")
        return await crawl_target(target_url, max_pages=max_pages)

    async def run_zap_spider(self, target_url: str, use_ajax: bool = True) -> list[str]:
        """Run ZAP traditional spider (and optional AJAX spider) and return discovered URLs."""
        self._enforce(target_url, action="zap_spider", team="red")
        return await run_zap_spider(self.zap, target_url, use_ajax=use_ajax)

    # ------------------------------------------------------------------
    # Active Scanning Tools (Red Team — requires `allow_active_scans = True`)
    # ------------------------------------------------------------------
    async def run_zap_active_scan(
        self,
        target_url: str,
        policy_name: Optional[str] = None,
    ) -> list[Finding]:
        """Run a narrow OWASP ZAP active scan and return parsed `Finding` objects."""
        self._enforce(target_url, action="zap_active_scan", team="red")
        raw_alerts = await self.zap.active_scan(target_url=target_url, policy_name=policy_name)
        return parse_zap_alerts(raw_alerts)

    # ------------------------------------------------------------------
    # Evidence & Risk Scoring (Blue / Joint)
    # ------------------------------------------------------------------
    def save_evidence(
        self,
        finding_id: str,
        tool_name: str,
        request: str = "",
        response: str = "",
        screenshot_bytes: Optional[bytes] = None,
        reproduction_step: str = "",
    ) -> Evidence:
        """Persist evidence artifacts to disk and return an `Evidence` contract."""
        evidence = self.evidence.save(
            assessment_id=self.assessment_id,
            finding_id=finding_id,
            tool_name=tool_name,
            request=request,
            response=response,
            screenshot_bytes=screenshot_bytes,
            reproduction_step=reproduction_step,
        )
        self._emit(action=f"save_evidence:{finding_id}", team="joint")
        return evidence

    def enrich_finding(
        self,
        finding: Finding,
        *,
        zap_plugin_id: Optional[str] = None,
        cvss_vector: Optional[str] = None,
    ) -> Finding:
        """Attach CWE mapping and CVSS v4.0 base score/severity to a confirmed finding."""
        finding = map_finding_cwe(finding, zap_plugin_id=zap_plugin_id)
        finding = score_finding(finding, vector=cvss_vector)
        self._emit(action=f"enrich_finding:{finding.id} ({finding.cwe})", team="blue")
        return finding
