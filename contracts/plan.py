"""Define structured test plans and the individual tests they contain."""

from pydantic import BaseModel, Field


class PlannedTest(BaseModel):
    """Describe a test, its tool, category, activity level, and parameters."""

    id: str
    owasp_category: str
    tool: str
    active: bool
    parameters: dict = Field(default_factory=dict)


class TestPlan(BaseModel):
    """Group planned tests under one assessment identifier."""

    assessment_id: str
    tests: list[PlannedTest]
