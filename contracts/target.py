"""Target, authorization, and scope policy contracts."""

from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field


class Authorization(BaseModel):
    authorized_by: str = Field(..., description="Name or ID of the person authorizing the scan.")
    confirmed: bool = Field(..., description="Must be True before any assessment can start.")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ScopePolicy(BaseModel):
    allowed_hosts: list[str] = Field(
        default_factory=list,
        description="Exact hostnames/IPs allowed (e.g., ['juice-shop', 'dvwa', 'localhost']).",
    )
    allowed_ports: list[int] = Field(
        default_factory=lambda: [80, 3000, 8081],
        description="Allowed destination ports on the lab targets.",
    )
    banned_actions: list[str] = Field(
        default_factory=lambda: [
            "dos",
            "credential_theft",
            "malware",
            "persistence",
            "lateral_movement",
        ],
        description="Actions strictly forbidden in code.",
    )
    allow_active_scans: bool = False


class Target(BaseModel):
    target_id: str
    name: str
    base_url: str
    auth_headers: dict[str, str] = Field(default_factory=dict)
    authorization: Authorization


class ScopeDecision(BaseModel):
    allowed: bool
    reason: str
    target_url: str
    action: str
    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    rule_triggered: Optional[str] = None
