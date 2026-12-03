"""Tests for tools/scope.py using lab/scope_tests.yaml."""

from pathlib import Path

import pytest
import yaml

from contracts.target import ScopePolicy
from tools.scope import check_scope

SCOPE_TESTS_PATH = Path(__file__).resolve().parents[2] / "lab" / "scope_tests.yaml"


def _load_cases():
    data = yaml.safe_load(SCOPE_TESTS_PATH.read_text(encoding="utf-8"))
    policy = ScopePolicy(**data["policy"])
    return [(policy, case) for case in data["cases"]]


@pytest.mark.parametrize("policy,case", _load_cases(), ids=lambda x: x["name"] if isinstance(x, dict) else "policy")
def test_scope_cases(policy: ScopePolicy, case: dict) -> None:
    decision = check_scope(
        target_url=case["target_url"],
        action=case["action"],
        policy=policy,
    )
    assert decision.allowed is case["expected_allowed"], decision.reason
