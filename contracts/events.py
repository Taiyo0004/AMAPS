from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


class AgentEvent(BaseModel):
    assessment_id: str
    agent: str
    action: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalRequest(BaseModel):
    assessment_id: str
    test_id: str
    reason: str


class ApprovalDecision(str, Enum):
    APPROVE = "approve"
    REJECT = "reject"
