"""HTTPX client wrapper for the OWASP ZAP Daemon REST API.

Phase 3-5 TODO:
- Use `httpx.AsyncClient` to talk to ZAP's JSON endpoints with `apikey` query param.
- `version()`: GET `/JSON/core/view/version/` (healthcheck).
- `get_alerts(base_url)`: GET `/JSON/core/view/alerts/`.
- `active_scan(target_url, policy_name)`:
    1. Start `/JSON/ascan/action/scan/` with `scanPolicyName`.
    2. Poll `/JSON/ascan/view/status/` until progress == 100.
    3. Fetch and return alerts via `get_alerts(target_url)`.
"""

from typing import Any, Optional


class ZapClient:
    """Thin async wrapper over the OWASP ZAP JSON API."""

    def __init__(
        self,
        base_url: str = "http://localhost:8080",
        api_key: str = "change-me-in-env",
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    async def version(self) -> str:
        """Healthcheck: return the running ZAP daemon version."""
        # TODO (Phase 3): Call /JSON/core/view/version/ with httpx
        raise NotImplementedError

    async def get_alerts(self, base_url: Optional[str] = None) -> list[dict[str, Any]]:
        """Fetch raw ZAP alerts, optionally filtered by target base URL."""
        # TODO (Phase 5): Call /JSON/core/view/alerts/ with httpx
        raise NotImplementedError

    async def active_scan(
        self,
        target_url: str,
        policy_name: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """Run a narrow ZAP active scan and return resulting raw alerts."""
        # TODO (Phase 5): Trigger active scan, poll status, return alerts
        raise NotImplementedError
