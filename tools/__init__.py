"""Layer 4 — Security Tooling & Gateway (owned by Aditya Naidu).

Agents and backend services should import from `tools.gateway` (and `tools.scope`
for pre-flight checks) rather than calling ZAP or Playwright directly.
"""

from tools.gateway import ScopeViolationError, ToolGateway
from tools.scope import check_scope

__all__ = ["ScopeViolationError", "ToolGateway", "check_scope"]
