"""Provide shared test fixtures for authorized lab assessments."""

import pytest

from contracts.target import Authorization, ScopePolicy, Target


@pytest.fixture
def allowed_target():
    """Return an explicitly authorized Juice Shop lab target."""
    return Target(
        url="http://juice-shop:3000",
        authorization=Authorization(
            is_authorized=True,
            authorized_by="Abhishek Pal",
        ),
        scope=ScopePolicy(allowed_hosts=["juice-shop"]),
    )
