"""Playwright crawler for discovering pages, forms, and input parameters.

Designed to handle both server-rendered apps (DVWA) and SPAs (OWASP Juice Shop).
"""

from typing import Any


async def crawl_target(target_url: str, max_pages: int = 25) -> dict[str, Any]:
    """Crawl `target_url` with headless Chromium via Playwright.

    Returns:
        dict with keys: `base_url`, `pages`, `forms`, `endpoints`.
    """
    # TODO (Phase 4): Implement Playwright BFS crawl + form/API endpoint extraction.
    raise NotImplementedError("Playwright crawler will be implemented in Phase 4.")
