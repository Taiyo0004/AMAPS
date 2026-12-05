"""HTTPX client wrapper for the OWASP ZAP Daemon REST API (owned by Aditya Naidu).

Talks to the ZAP container (`http://zap:8080` in Docker, `http://localhost:8080` locally)
using ZAP's JSON API endpoints:
- Core:       /JSON/core/view/version/, /JSON/core/view/alerts/
- Spider:     /JSON/spider/action/scan/, /JSON/spider/view/status/, /JSON/spider/view/results/
- AJAX Spider:/JSON/ajaxSpider/action/scan/, /JSON/ajaxSpider/view/status/, /JSON/ajaxSpider/view/results/
- Active Scan:/JSON/ascan/action/scan/, /JSON/ascan/view/status/
"""

import asyncio
from typing import Any, Optional

import httpx


class ZapClient:
    """Async HTTPX wrapper around the OWASP ZAP REST API."""

    def __init__(
        self,
        base_url: str = "http://localhost:8080",
        api_key: str = "change-me-in-env",
        timeout: float = 30.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.transport = transport

    async def _get(self, path: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        """Send an authenticated GET request to ZAP's JSON API."""
        query = {"apikey": self.api_key, **(params or {})}
        async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport) as client:
            resp = await client.get(f"{self.base_url}{path}", params=query)
            resp.raise_for_status()
            return resp.json()

    async def version(self) -> str:
        """Healthcheck: return the running ZAP daemon version."""
        data = await self._get("/JSON/core/view/version/")
        return str(data.get("version", "unknown"))

    async def get_alerts(self, base_url: Optional[str] = None) -> list[dict[str, Any]]:
        """Fetch raw ZAP alerts, optionally filtered by target base URL."""
        params = {"baseurl": base_url} if base_url else {}
        data = await self._get("/JSON/core/view/alerts/", params=params)
        return list(data.get("alerts", []))

    async def spider(
        self,
        target_url: str,
        poll_interval: float = 1.0,
        max_wait: float = 120.0,
    ) -> list[str]:
        """Run ZAP's traditional HTML spider and return discovered URLs."""
        start = await self._get("/JSON/spider/action/scan/", params={"url": target_url})
        scan_id = str(start["scan"])

        elapsed = 0.0
        while elapsed < max_wait:
            status_data = await self._get("/JSON/spider/view/status/", params={"scanId": scan_id})
            if int(status_data.get("status", 0)) >= 100:
                break
            await asyncio.sleep(poll_interval)
            elapsed += poll_interval

        results = await self._get("/JSON/spider/view/results/", params={"scanId": scan_id})
        return [str(u) for u in results.get("results", [])]

    async def ajax_spider(
        self,
        target_url: str,
        poll_interval: float = 1.0,
        max_wait: float = 120.0,
    ) -> list[str]:
        """Run ZAP's AJAX spider (for JavaScript SPAs like OWASP Juice Shop)."""
        await self._get("/JSON/ajaxSpider/action/scan/", params={"url": target_url})

        elapsed = 0.0
        while elapsed < max_wait:
            status_data = await self._get("/JSON/ajaxSpider/view/status/")
            if str(status_data.get("status", "")).lower() == "stopped":
                break
            await asyncio.sleep(poll_interval)
            elapsed += poll_interval

        results = await self._get("/JSON/ajaxSpider/view/results/", params={"start": 0, "count": 500})
        urls: list[str] = []
        for item in results.get("results", []):
            if isinstance(item, dict) and item.get("url"):
                urls.append(str(item["url"]))
            elif isinstance(item, str):
                urls.append(item)
        return urls

    async def active_scan(
        self,
        target_url: str,
        policy_name: Optional[str] = None,
        poll_interval: float = 2.0,
        max_wait: float = 300.0,
    ) -> list[dict[str, Any]]:
        """Run a narrow ZAP active scan and return resulting raw alerts."""
        params: dict[str, Any] = {"url": target_url, "recurse": "true"}
        if policy_name:
            params["scanPolicyName"] = policy_name

        start = await self._get("/JSON/ascan/action/scan/", params=params)
        scan_id = str(start["scan"])

        elapsed = 0.0
        while elapsed < max_wait:
            status_data = await self._get("/JSON/ascan/view/status/", params={"scanId": scan_id})
            if int(status_data.get("status", 0)) >= 100:
                break
            await asyncio.sleep(poll_interval)
            elapsed += poll_interval

        return await self.get_alerts(base_url=target_url)
