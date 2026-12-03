"""OWASP ZAP Spider + AJAX Spider wrapper."""

from tools.zap.client import ZapClient


async def run_zap_spider(
    zap_client: ZapClient,
    target_url: str,
    use_ajax: bool = True,
) -> list[str]:
    """Run ZAP traditional spider (and optionally AJAX spider for SPAs like Juice Shop)."""
    # TODO (Phase 4): Trigger ZAP /JSON/spider/action/scan/ and poll status until 100%.
    raise NotImplementedError("ZAP spider wrapper will be implemented in Phase 4.")
