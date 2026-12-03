"""Scope & Policy Engine (owned by Aditya Naidu).

Phase 3 TODO:
- Parse `target_url` with `urllib.parse.urlparse`.
- Block banned actions in `policy.banned_actions` unconditionally.
- Allow only `http` and `https` schemes.
- Allow only hostnames listed in `policy.allowed_hosts` and ports in `policy.allowed_ports`.
- Block active actions (e.g., `zap_active_scan`, `form_submit`) unless `policy.allow_active_scans` is True.
- Return a `ScopeDecision` explaining why the request was allowed or blocked.
"""

from contracts.target import ScopeDecision, ScopePolicy


def check_scope(
    target_url: str,
    action: str,
    policy: ScopePolicy,
) -> ScopeDecision:
    """Validate whether `action` against `target_url` is permitted by `policy`."""
    # TODO (Phase 3): Implement scope and policy validation rules.
    raise NotImplementedError("Implement check_scope() in Phase 3.")
