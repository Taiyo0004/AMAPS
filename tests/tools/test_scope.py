"""Tests for tools/scope.py using lab/scope_tests.yaml."""

from pathlib import Path

import pytest
import yaml

from contracts.target import ScopePolicy
from tools.scope import check_scope

SCOPE_TESTS_PATH = Path(__file__).resolve().parents[2] / "lab" / "scope_tests.yaml"


def _load_cases():
    data = yaml.safe_load(SCOPE_TESTS_PATH.read_text(encoding="utf-8"))
    raw_policy = data["policy"]
    policy = ScopePolicy(allowed_hosts=raw_policy["allowed_hosts"])
    allowed_ports = raw_policy.get("allowed_ports", [80, 3000, 8081])
    allow_active = raw_policy.get("allow_active_scans", False)
    return [(policy, allowed_ports, allow_active, case) for case in data["cases"]]


@pytest.mark.parametrize(
    "policy,allowed_ports,allow_active,case",
    _load_cases(),
    ids=lambda x: x["name"] if isinstance(x, dict) else "cfg",
)
def test_scope_cases(policy: ScopePolicy, allowed_ports: list[int], allow_active: bool, case: dict) -> None:
    decision = check_scope(
        target_url=case["target_url"],
        action=case["action"],
        policy=policy,
        allowed_ports=allowed_ports,
        allow_active_scans=allow_active,
    )
    assert decision.allowed is case["expected_allowed"], decision.reason
