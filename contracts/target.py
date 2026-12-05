"""Define target authorization, allowed scope, and scope-decision contracts."""

from pydantic import BaseModel, HttpUrl


class Authorization(BaseModel):
    """Record whether a target is authorized and who authorized it."""

    is_authorized: bool
    authorized_by: str


class ScopePolicy(BaseModel):
    """List permitted target hosts and actions that must remain prohibited."""

    allowed_hosts: list[str]
    banned_actions: list[str] = [
        "dos",
        "credential_theft",
        "malware",
        "persistence",
        "lateral_movement",
    ]


class Target(BaseModel):
    """Combine a target URL with its authorization and scope policy."""

    url: HttpUrl
    authorization: Authorization
    scope: ScopePolicy


class ScopeDecision(BaseModel):
    """Record whether a target or operation passed the scope check."""

    allowed: bool
    reason: str
