"""End-to-end Red Team Recon pipeline test (all 3 passive tools via ToolGateway).

Runs:
1. `gateway.run_fingerprint(url)`
2. `gateway.run_playwright_crawl(url)`
3. `gateway.run_zap_spider(url)`

- Under `pytest`: runs offline with mocks and writes `data/recon_output_mock.json`.
- Run directly (`python tests/tools/test_recon_pipeline.py`): runs LIVE against your
  Docker lab (Juice Shop + OWASP ZAP) and writes `data/recon_output_live.json`.
"""

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx

import tools.gateway as gateway_mod
from contracts.events import AgentEvent
from contracts.target import ScopePolicy
from tools.gateway import ToolGateway
from tools.zap.client import ZapClient

OUTPUT_DIR = Path(__file__).resolve().parents[2] / "data"


def _mock_zap_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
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
                json={"results": [{"url": "http://juice-shop:3000/rest/user/login"}]},
            )
        return httpx.Response(404, json={"error": path})

    return httpx.MockTransport(handler)


def test_recon_pipeline_all_three_tools_and_save_json(monkeypatch) -> None:
    """Offline pytest check: runs all 3 recon tools via ToolGateway and saves JSON."""

    async def fake_fingerprint(url: str) -> dict[str, Any]:
        return {
            "url": url,
            "status_code": 200,
            "headers": {"x-frame-options": "SAMEORIGIN", "x-content-type-options": "nosniff"},
            "missing_security_headers": ["content-security-policy"],
            "technologies": ["Angular", "OWASP Juice Shop"],
        }

    async def fake_crawl(url: str, max_pages: int = 25) -> dict[str, Any]:
        return {
            "base_url": url,
            "pages": [url, f"{url}#/login", f"{url}#/search"],
            "forms": [
                {
                    "page_url": f"{url}#/login",
                    "method": "POST",
                    "action": f"{url}rest/user/login",
                    "inputs": [
                        {"name": "email", "type": "email"},
                        {"name": "password", "type": "password"},
                    ],
                }
            ],
            "endpoints": [f"POST {url}rest/user/login", f"GET {url}rest/products/search"],
        }

    monkeypatch.setattr(gateway_mod, "fingerprint_target", fake_fingerprint)
    monkeypatch.setattr(gateway_mod, "crawl_target", fake_crawl)

    events: list[AgentEvent] = []
    policy = ScopePolicy(allowed_hosts=["juice-shop", "localhost"])
    zap = ZapClient(base_url="http://zap:8080", api_key="test", transport=_mock_zap_transport())
    gw = ToolGateway(
        assessment_id="recon-demo-mock",
        policy=policy,
        allowed_ports=[3000],
        zap_client=zap,
        on_event=events.append,
    )

    async def _run() -> dict[str, Any]:
        target = "http://juice-shop:3000/"
        fingerprint = await gw.run_fingerprint(target)
        crawl = await gw.run_playwright_crawl(target, max_pages=10)
        zap_urls = await gw.run_zap_spider(target, use_ajax=True)
        return {
            "assessment_id": gw.assessment_id,
            "target": target,
            "fingerprint": fingerprint,
            "playwright_crawl": crawl,
            "zap_spider_urls": zap_urls,
            "events": [e.model_dump(mode="json") for e in events],
        }

    output = asyncio.run(_run())

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    out_file = OUTPUT_DIR / "recon_output_mock.json"
    out_file.write_text(json.dumps(output, indent=2), encoding="utf-8")

    assert out_file.exists()
    assert "OWASP Juice Shop" in output["fingerprint"]["technologies"]
    assert len(output["playwright_crawl"]["forms"]) == 1
    assert "http://juice-shop:3000/rest/user/login" in output["zap_spider_urls"]
    assert len(output["events"]) == 3


async def run_live_recon_against_docker() -> Path:
    """Run all 3 recon tools LIVE against your local Docker lab and save JSON.

    Note:
    - Host tools (HTTPX fingerprint + Playwright) talk to `http://localhost:3000`.
    - ZAP runs *inside* Docker on `lab_net`, so ZAP scans `http://juice-shop:3000`.
    """
    events: list[AgentEvent] = []
    policy = ScopePolicy(allowed_hosts=["localhost", "juice-shop"])
    gw = ToolGateway(
        assessment_id="recon-demo-live",
        policy=policy,
        allowed_ports=[3000],
        on_event=events.append,
    )

    host_target = "http://localhost:3000"
    docker_target = "http://juice-shop:3000"

    print("1/3 Running HTTPX fingerprint on", host_target)
    fingerprint = await gw.run_fingerprint(host_target)

    print("2/3 Running Playwright crawl on", host_target)
    try:
        crawl: dict[str, Any] = await gw.run_playwright_crawl(host_target, max_pages=10)
    except ImportError as err:
        crawl = {"skipped": True, "reason": str(err)}

    print("3/3 Running OWASP ZAP spider on", docker_target, "(traditional spider, fast)")
    zap_urls = await gw.run_zap_spider(docker_target, use_ajax=False)

    output = {
        "assessment_id": gw.assessment_id,
        "host_target": host_target,
        "docker_target": docker_target,
        "fingerprint": fingerprint,
        "playwright_crawl": crawl,
        "zap_spider_urls": zap_urls,
        "events": [e.model_dump(mode="json") for e in events],
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    out_file = OUTPUT_DIR / "recon_output_live.json"
    out_file.write_text(json.dumps(output, indent=2), encoding="utf-8")
    return out_file


if __name__ == "__main__":
    saved = asyncio.run(run_live_recon_against_docker())
    print(f"Saved live recon output to: {saved}")
