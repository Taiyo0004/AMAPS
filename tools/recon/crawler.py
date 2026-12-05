"""Playwright headless browser crawler (owned by Aditya Naidu).

Passive recon tool (no human approval required):
- Opens the target in headless Chromium so JavaScript SPAs (like OWASP Juice Shop)
  actually render their DOM and fire XHR/fetch API calls.
- Performs a same-origin Breadth-First Search (BFS) crawl up to `max_pages`.
- Extracts:
  1. `pages`: visited same-origin URLs
  2. `forms`: HTML forms with method, action URL, and input field names/types
  3. `endpoints`: XHR/fetch API calls observed in browser network traffic
"""

from collections import deque
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

_EXTRACT_DOM_JS = """
() => {
  const links = Array.from(document.querySelectorAll('a[href]'))
    .map(a => a.getAttribute('href'))
    .filter(Boolean);

  const forms = Array.from(document.querySelectorAll('form')).map(form => ({
    method: (form.getAttribute('method') || 'GET').toUpperCase(),
    action: form.getAttribute('action') || window.location.pathname,
    inputs: Array.from(form.querySelectorAll('input, textarea, select')).map(el => ({
      name: el.getAttribute('name') || el.getAttribute('id') || '',
      type: el.getAttribute('type') || el.tagName.toLowerCase(),
    })).filter(i => i.name),
  }));

  return { links, forms };
}
"""


def is_same_origin(base_url: str, candidate_url: str) -> bool:
    """Return True only if `candidate_url` shares scheme, hostname, and port with `base_url`."""
    b = urlparse(base_url)
    c = urlparse(candidate_url)
    if c.scheme not in {"http", "https"} or not c.hostname:
        return False
    b_port = b.port or (443 if b.scheme == "https" else 80)
    c_port = c.port or (443 if c.scheme == "https" else 80)
    return b.scheme == c.scheme and b.hostname == c.hostname and b_port == c_port


def normalize_url(base_url: str, href: str) -> Optional[str]:
    """Resolve relative `href` against `base_url` and drop non-HTTP / off-origin links."""
    href = href.strip()
    if not href or href.startswith(("mailto:", "tel:", "javascript:")):
        return None
    full = urljoin(base_url, href)
    return full if is_same_origin(base_url, full) else None


async def crawl_target(
    target_url: str,
    max_pages: int = 25,
    timeout_ms: int = 10_000,
) -> dict[str, Any]:
    """Crawl `target_url` with headless Chromium via Playwright (same-origin BFS)."""
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise ImportError(
            "Playwright is not installed. Run `pip install playwright` and "
            "`playwright install chromium` to use the browser crawler."
        ) from exc

    visited: set[str] = set()
    queue: deque[str] = deque([target_url])
    forms: list[dict[str, Any]] = []
    api_endpoints: set[str] = set()

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context(ignore_https_errors=True)
        page = await context.new_page()

        # Passively record same-origin XHR/fetch API requests (essential for Juice Shop SPA)
        def _on_request(request: Any) -> None:
            if request.resource_type in {"xhr", "fetch"} and is_same_origin(target_url, request.url):
                api_endpoints.add(f"{request.method} {request.url}")

        page.on("request", _on_request)

        try:
            while queue and len(visited) < max_pages:
                current = queue.popleft()
                if current in visited:
                    continue
                visited.add(current)

                try:
                    await page.goto(current, wait_until="networkidle", timeout=timeout_ms)
                except Exception:
                    continue

                dom_data = await page.evaluate(_EXTRACT_DOM_JS)
                for form in dom_data.get("forms", []):
                    form["page_url"] = current
                    form["action"] = urljoin(current, form.get("action", ""))
                    forms.append(form)

                for href in dom_data.get("links", []):
                    next_url = normalize_url(current, href)
                    if next_url and next_url not in visited:
                        queue.append(next_url)
        finally:
            await browser.close()

    return {
        "base_url": target_url,
        "pages": sorted(visited),
        "forms": forms,
        "endpoints": sorted(api_endpoints),
    }


async def capture_screenshot(target_url: str, timeout_ms: int = 10_000) -> bytes:
    """Open `target_url` in headless Chromium and return full-page PNG bytes for evidence."""
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise ImportError(
            "Playwright is not installed. Run `pip install playwright` and "
            "`playwright install chromium`."
        ) from exc

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        try:
            page = await browser.new_page()
            await page.goto(target_url, wait_until="networkidle", timeout=timeout_ms)
            return await page.screenshot(full_page=True)
        finally:
            await browser.close()
