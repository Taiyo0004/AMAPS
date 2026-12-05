"""Scope & Policy Engine (owned by Aditya Naidu).

Every tool call and assessment start passes through `check_scope()`.
Aligned with the shared `contracts.target.ScopePolicy` and `ScopeDecision`.

Enforces AegisPen Lab Safety Rules:
1. Banned actions (DoS, credential theft, malware, persistence, lateral movement) are ALWAYS blocked.
2. Only `http` and `https` schemes are allowed (blocks `file://`, `ftp://`, `javascript:`, etc.).
3. URLs containing embedded credentials (`user@host`) or whitespace/newlines are blocked.
4. Hostname must match `policy.allowed_hosts` EXACTLY.
5. Destination port must be in `allowed_ports` (default lab ports: 80, 3000, 8081).
6. Active actions (`zap_active_scan`, `form_submit`, `active_test`) require `allow_active_scans=True`
   (only enabled after human approval).
"""

from typing import Optional, Sequence
from urllib.parse import urlparse

from contracts.target import ScopeDecision, ScopePolicy

ALLOWED_SCHEMES = {"http", "https"}
ACTIVE_ACTIONS = {"zap_active_scan", "form_submit", "active_test"}
DEFAULT_LAB_PORTS: tuple[int, ...] = (80, 3000, 8081)


def _deny(reason: str) -> ScopeDecision:
    """Helper to build a blocked ScopeDecision."""
    return ScopeDecision(allowed=False, reason=reason)


def check_scope(
    target_url: str,
    action: str,
    policy: ScopePolicy,
    *,
    allowed_ports: Optional[Sequence[int]] = DEFAULT_LAB_PORTS,
    allow_active_scans: bool = False,
) -> ScopeDecision:
    """Validate whether `action` against `target_url` is permitted by `policy`."""
    normalized_action = action.strip().lower()

    # 1. Block banned actions unconditionally (even on allowed lab hosts)
    banned = {a.strip().lower() for a in policy.banned_actions}
    if normalized_action in banned:
        return _deny(f"banned_action: Action '{action}' is explicitly banned by scope policy.")

    # 2. Reject empty URLs or URLs containing whitespace/control characters
    if not target_url or any(ch.isspace() for ch in target_url):
        return _deny("malformed_url: Target URL is empty or contains whitespace/control characters.")

    # 3. Parse URL and verify scheme + host exist
    try:
        parsed = urlparse(target_url)
    except ValueError:
        return _deny(f"malformed_url: Could not parse target URL '{target_url}'.")

    if parsed.scheme.lower() not in ALLOWED_SCHEMES or not parsed.hostname:
        return _deny(f"invalid_scheme_or_host: Disallowed scheme or missing hostname in '{target_url}'.")

    # 4. Block userinfo in URL (e.g., http://juice-shop@evil.com/)
    if parsed.username is not None or parsed.password is not None:
        return _deny("embedded_credentials: URLs with embedded credentials (user@host) are not allowed.")

    # 5. Exact hostname allowlist check
    hostname = parsed.hostname.lower()
    allowed_hosts = {h.strip().lower() for h in policy.allowed_hosts}
    if hostname not in allowed_hosts:
        return _deny(
            f"host_not_allowed: Host '{hostname}' is not in allowed_hosts: {sorted(allowed_hosts)}."
        )

    # 6. Destination port allowlist check (defaults: 80 for http, 443 for https)
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError:
        return _deny(f"invalid_port: Invalid port in target URL '{target_url}'.")

    if allowed_ports and port not in allowed_ports:
        return _deny(f"port_not_allowed: Port {port} is not in allowed_ports: {list(allowed_ports)}.")

    # 7. Human-approval gate for active actions
    if normalized_action in ACTIVE_ACTIONS and not allow_active_scans:
        return _deny(
            f"active_scan_not_approved: Active action '{action}' requires human approval before execution."
        )

    return ScopeDecision(
        allowed=True,
        reason="Target and action are within authorized scope.",
    )
