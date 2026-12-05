"""Tests for tools/recon/fingerprint.py using offline httpx.MockTransport."""

import asyncio

import httpx

from tools.recon.fingerprint import fingerprint_target


def test_fingerprint_detects_juice_shop_stack() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={"X-Powered-By": "Express"},
            text="<html><title>OWASP Juice Shop</title><body><app-root></app-root></body></html>",
        )

    result = asyncio.run(
        fingerprint_target(
            "http://juice-shop:3000/",
            transport=httpx.MockTransport(handler),
        )
    )
    assert result["status_code"] == 200
    assert "Express" in result["technologies"]
    assert "Angular" in result["technologies"]
    assert "OWASP Juice Shop" in result["technologies"]
    assert "content-security-policy" in result["missing_security_headers"]


def test_fingerprint_detects_dvwa_stack() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={
                "Server": "Apache/2.4.54 (Debian)",
                "Set-Cookie": "PHPSESSID=abc123; path=/",
                "X-Frame-Options": "DENY",
            },
            text="<html><title>Damn Vulnerable Web Application (DVWA)</title></html>",
        )

    result = asyncio.run(
        fingerprint_target(
            "http://dvwa:80/login.php",
            transport=httpx.MockTransport(handler),
        )
    )
    assert "Apache" in result["technologies"]
    assert "PHP" in result["technologies"]
    assert "DVWA" in result["technologies"]
    assert "x-frame-options" not in result["missing_security_headers"]
