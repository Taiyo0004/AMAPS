"""Tests for tools/gateway.py (scope enforcement + audit event logging)."""

import asyncio

import pytest

from contracts.events import AgentEvent
from contracts.target import ScopePolicy
from tools.gateway import ScopeViolationError, ToolGateway


def test_gateway_blocks_out_of_scope_and_logs_event() -> None:
    events: list[AgentEvent] = []
    policy = ScopePolicy(allowed_hosts=["juice-shop", "dvwa"])
    gw = ToolGateway(
        assessment_id="run-1",
        policy=policy,
        allowed_ports=[80, 3000],
        allow_active_scans=False,
        on_event=events.append,
    )

    with pytest.raises(ScopeViolationError) as exc_info:
        asyncio.run(gw.run_fingerprint("https://google.com/"))

    assert "host_not_allowed" in exc_info.value.decision.reason
    assert len(events) == 1
    assert events[0].agent == "tool_gateway"
    assert events[0].team == "red"
    assert events[0].action.startswith("blocked:fingerprint")


def test_gateway_blocks_unapproved_active_scan() -> None:
    events: list[AgentEvent] = []
    policy = ScopePolicy(allowed_hosts=["juice-shop"])
    gw = ToolGateway(
        assessment_id="run-2",
        policy=policy,
        allowed_ports=[3000],
        allow_active_scans=False,
        on_event=events.append,
    )

    with pytest.raises(ScopeViolationError) as exc_info:
        asyncio.run(gw.run_zap_active_scan("http://juice-shop:3000/rest/user/login"))

    assert "active_scan_not_approved" in exc_info.value.decision.reason
    assert len(events) == 1
    assert events[0].action.startswith("blocked:zap_active_scan")
