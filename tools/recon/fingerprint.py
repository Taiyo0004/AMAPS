"""Tech stack fingerprinting from HTTP response headers, cookies, and HTML (owned by Aditya Naidu).

Passive recon tool (no human approval required):
- Sends a single HTTP GET request via `httpx.AsyncClient`.
- Extracts server/framework headers and flags missing security headers.
- Detects technologies (e.g., Angular/Express on OWASP Juice Shop, PHP/Apache on DVWA)
  so Abhishek's Planning & Test Selection agents know what to test.
"""

from typing import Any, Mapping, Optional

import httpx

INTERESTING_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "strict-transport-security",
    "set-cookie",
)

RECOMMENDED_SECURITY_HEADERS = (
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
)


def analyze_response(
    url: str,
    status_code: int,
    headers: Mapping[str, str],
    body: str = "",
) -> dict[str, Any]:
    """Pure parser that detects tech stack and missing security headers from an HTTP response."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    headers_found = {
        h: lower_headers[h] for h in INTERESTING_HEADERS if h in lower_headers
    }
    missing_security_headers = [
        h for h in RECOMMENDED_SECURITY_HEADERS if h not in lower_headers
    ]

    technologies: set[str] = set()
    server = lower_headers.get("server", "").lower()
    powered_by = lower_headers.get("x-powered-by", "").lower()
    cookies = lower_headers.get("set-cookie", "").lower()
    body_lower = body.lower()

    # Server & Backend clues
    if "apache" in server:
        technologies.add("Apache")
    if "nginx" in server:
        technologies.add("Nginx")
    if "express" in powered_by:
        technologies.add("Express")
        technologies.add("Node.js")
    if "php" in powered_by or "phpsessid" in cookies:
        technologies.add("PHP")
    if "asp.net" in powered_by or "x-aspnet-version" in lower_headers:
        technologies.add("ASP.NET")

    # Frontend & Target App clues
    if "ng-version" in body_lower or "<app-root" in body_lower:
        technologies.add("Angular")
    if "react" in body_lower or "data-reactroot" in body_lower:
        technologies.add("React")
    if "owasp juice shop" in body_lower:
        technologies.add("OWASP Juice Shop")
    if "damn vulnerable web application" in body_lower or "dvwa" in body_lower:
        technologies.add("DVWA")

    return {
        "url": url,
        "status_code": status_code,
        "headers": headers_found,
        "missing_security_headers": missing_security_headers,
        "technologies": sorted(technologies),
    }


async def fingerprint_target(
    target_url: str,
    timeout: float = 10.0,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> dict[str, Any]:
    """Fetch `target_url` via HTTPX and return detected headers and technologies."""
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=True,
        transport=transport,
    ) as client:
        resp = await client.get(target_url)

    return analyze_response(
        url=str(resp.url),
        status_code=resp.status_code,
        headers=resp.headers,
        body=resp.text,
    )
