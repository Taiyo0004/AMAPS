"""Converts raw OWASP ZAP JSON alerts into typed `contracts.Finding` objects.

Phase 5 TODO:
- Map ZAP alert fields (`alert`, `url`, `param`, `risk`, `cweid`, `pluginId`, `description`, `solution`)
  into `contracts.finding.Finding`.
- Map ZAP `risk` strings (`Informational`, `Low`, `Medium`, `High`) to `Severity`.
- Build an `Evidence` object from `attack`, `evidence`, and `other`.
"""

from typing import Any

from contracts.finding import Finding


def parse_zap_alerts(raw_alerts: list[dict[str, Any]]) -> list[Finding]:
    """Normalize raw ZAP alert dicts into AegisPen `Finding` models."""
    # TODO (Phase 5): Parse raw ZAP alert dicts into list[Finding]
    raise NotImplementedError("Implement parse_zap_alerts() in Phase 5.")
