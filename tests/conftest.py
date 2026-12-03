"""Shared pytest fixtures so tests run offline without Docker, ZAP, or an LLM API."""

from typing import Any, Optional

import pytest

from contracts.target import ScopePolicy
from tools.evidence import EvidenceStore
from tools.gateway import ToolGateway


class FakeZapClient:
    """Offline mock of `tools.zap.client.ZapClient` for unit and CI tests."""

    async def version(self) -> str:
        return "2.15.0-mock"

    async def get_alerts(self, base_url: Optional[str] = None) -> list[dict[str, Any]]:
        return [
            {
                "pluginId": "40018",
                "alert": "SQL Injection",
                "risk": "High",
                "url": f"{base_url or 'http://juice-shop:3000'}/rest/user/login",
                "param": "email",
                "cweid": "89",
                "description": "SQL injection may be possible.",
                "solution": "Use parameterized queries.",
                "attack": "' OR 1=1--",
                "evidence": "SQLITE_ERROR",
            }
        ]

    async def active_scan(
        self,
        target_url: str,
        policy_name: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        return await self.get_alerts(base_url=target_url)


@pytest.fixture
def default_lab_policy() -> ScopePolicy:
    return ScopePolicy(
        allowed_hosts=["juice-shop", "dvwa", "localhost"],
        allowed_ports=[80, 3000, 8081],
        allow_active_scans=False,
    )


@pytest.fixture
def mock_gateway(tmp_path, default_lab_policy: ScopePolicy) -> ToolGateway:
    """Ready-to-use ToolGateway backed by FakeZapClient and a temp evidence dir."""
    return ToolGateway(
        assessment_id="test-assessment-001",
        policy=default_lab_policy,
        zap_client=FakeZapClient(),
        evidence_store=EvidenceStore(base_dir=str(tmp_path / "evidence")),
    )
