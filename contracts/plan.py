from pydantic import BaseModel, Field


class PlannedTest(BaseModel):
    id: str
    owasp_category: str
    tool: str
    active: bool
    parameters: dict = Field(default_factory=dict)


class TestPlan(BaseModel):
    assessment_id: str
    tests: list[PlannedTest]
