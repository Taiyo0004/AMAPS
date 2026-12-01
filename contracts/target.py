from pydantic import BaseModel, HttpUrl


class Authorization(BaseModel):
    is_authorized: bool
    authorized_by: str


class ScopePolicy(BaseModel):
    allowed_hosts: list[str]
    banned_actions: list[str] = [
        "dos",
        "credential_theft",
        "malware",
        "persistence",
        "lateral_movement",
    ]


class Target(BaseModel):
    url: HttpUrl
    authorization: Authorization
    scope: ScopePolicy


class ScopeDecision(BaseModel):
    allowed: bool
    reason: str
