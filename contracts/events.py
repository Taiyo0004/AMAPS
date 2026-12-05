"""Define activity events and approval request/decision contracts."""

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class AgentEvent(BaseModel):
    """Describe an assessment action and the team that performed it."""

    assessment_id: str
    agent: str
    action: str
    team: Literal["red", "blue", "joint"] = "joint"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalRequest(BaseModel):
    """Describe why a planned test needs human approval."""

    assessment_id: str
    test_id: str
    reason: str


class ApprovalDecision(str, Enum):
    """Represent the user's approval response for a planned test."""

    APPROVE = "approve"
    REJECT = "reject"
