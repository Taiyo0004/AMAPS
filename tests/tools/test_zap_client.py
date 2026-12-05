"""Offline tests for tools/zap/client.py and tools/recon/zap_spider.py using MockTransport."""

import asyncio

import httpx

from tools.recon.zap_spider import run_zap_spider
from tools.zap.client import ZapClient


def _build_mock_zap_transport() -> httpx.MockTransport:
    """Simulates OWASP ZAP's REST API endpoints offline."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/JSON/core/view/version/":
            return httpx.Response(200, json={"version": "2.15.0"})
        if path == "/JSON/spider/action/scan/":
            return httpx.Response(200, json={"scan": "1"})
        if path == "/JSON/spider/view/status/":
            return httpx.Response(200, json={"status": "100"})
        if path == "/JSON/spider/view/results/":
            return httpx.Response(
                200,
                json={"results": ["http://juice-shop:3000/", "http://juice-shop:3000/robots.txt"]},
            )
        if path == "/JSON/ajaxSpider/action/scan/":
            return httpx.Response(200, json={"Result": "OK"})
        if path == "/JSON/ajaxSpider/view/status/":
            return httpx.Response(200, json={"status": "stopped"})
        if path == "/JSON/ajaxSpider/view/results/":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"url": "http://juice-shop:3000/rest/user/login"},
                        {"url": "http://juice-shop:3000/"},
                    ]
                },
            )
        if path == "/JSON/ascan/action/scan/":
            return httpx.Response(200, json={"scan": "7"})
        if path == "/JSON/ascan/view/status/":
            return httpx.Response(200, json={"status": "100"})
        if path == "/JSON/core/view/alerts/":
            return httpx.Response(
                200,
                json={
                    "alerts": [
                        {
                            "pluginId": "40018",
                            "alert": "SQL Injection",
                            "risk": "High",
                            "url": "http://juice-shop:3000/rest/user/login",
                            "param": "email",
                            "cweid": "89",
                        }
                    ]
                },
            )
        return httpx.Response(404, json={"error": f"unhandled path {path}"})

    return httpx.MockTransport(handler)


def test_zap_client_version_and_active_scan() -> None:
    client = ZapClient(
        base_url="http://zap:8080",
        api_key="test-key",
        transport=_build_mock_zap_transport(),
    )
    assert asyncio.run(client.version()) == "2.15.0"

    alerts = asyncio.run(
        client.active_scan(
            "http://juice-shop:3000/rest/user/login",
            policy_name="sqli_light",
            poll_interval=0.0,
        )
    )
    assert len(alerts) == 1
    assert alerts[0]["alert"] == "SQL Injection"


def test_run_zap_spider_merges_and_deduplicates() -> None:
    client = ZapClient(
        base_url="http://zap:8080",
        api_key="test-key",
        transport=_build_mock_zap_transport(),
    )
    urls = asyncio.run(run_zap_spider(client, "http://juice-shop:3000/", use_ajax=True))
    assert urls == [
        "http://juice-shop:3000/",
        "http://juice-shop:3000/rest/user/login",
        "http://juice-shop:3000/robots.txt",
    ]
