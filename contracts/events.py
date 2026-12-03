"""Audit log event and human-in-the-loop approval contracts."""

from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, Field


class AgentEvent(BaseModel):
    event_id: str
    assessment_id: str
    agent_name: str
    action: str
    status: str = "ok"
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalRequest(BaseModel):
    request_id: str
    assessment_id: str
    action: str
    target_url: str
    tool: str
    reason: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalDecision(BaseModel):
    request_id: str
    approved: bool
    decided_by: str
    comment: Optional[str] = None
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
