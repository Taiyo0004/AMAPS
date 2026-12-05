"""OWASP ZAP Spider + AJAX Spider wrapper (owned by Aditya Naidu).

Combines traditional spider (fast for classic HTML apps like DVWA) and
AJAX spider (needed for JavaScript SPAs like OWASP Juice Shop) into a single
deduplicated list of discovered URLs.
"""

from tools.zap.client import ZapClient


async def run_zap_spider(
    zap_client: ZapClient,
    target_url: str,
    use_ajax: bool = True,
) -> list[str]:
    """Run ZAP spider (and optionally AJAX spider) and return sorted unique URLs."""
    discovered: set[str] = set()

    traditional_urls = await zap_client.spider(target_url)
    discovered.update(traditional_urls)

    if use_ajax:
        ajax_urls = await zap_client.ajax_spider(target_url)
        discovered.update(ajax_urls)

    return sorted(discovered)
