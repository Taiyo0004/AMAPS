"""Test planning and test selection contracts."""

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class TestMode(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"


class PlannedTest(BaseModel):
    test_id: str
    owasp_category: str = Field(..., description="e.g., 'A01:2021-Broken Access Control'")
    tool: str = Field(..., description="Gateway tool name, e.g., 'zap_active_scan', 'playwright_crawl'")
    target_url: str
    mode: TestMode = TestMode.PASSIVE
    policy_name: str | None = Field(
        default=None,
        description="Optional narrow ZAP scan policy name (e.g., 'sqli_light', 'xss_light').",
    )
    params: dict[str, Any] = Field(default_factory=dict)


class TestPlan(BaseModel):
    assessment_id: str
    target_url: str
    owasp_categories: list[str] = Field(default_factory=list)
    tests: list[PlannedTest] = Field(default_factory=list)
