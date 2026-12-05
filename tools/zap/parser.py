"""Converts raw OWASP ZAP JSON alerts into typed `contracts.Finding` objects.

Normalizes fields, deduplicates `(pluginId, url, param)` tuples, maps CWE IDs,
and outputs `contracts.finding.Finding` models matching the shared schema.
"""

import uuid
from typing import Any, Optional

from contracts.finding import Evidence, Finding, FindingStatus, Severity
from tools.scoring.cwe_map import ZAP_PLUGIN_TO_CWE

ZAP_RISK_MAP: dict[str, Severity] = {
    "informational": Severity.NONE,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
}


def _normalize_cwe(raw_cwe: Any, plugin_id: str = "") -> Optional[str]:
    """Convert ZAP's numeric `cweid` (e.g., '89') to 'CWE-89', with pluginId fallback."""
    value = str(raw_cwe or "").strip()
    if value and value not in {"-1", "0"}:
        return value if value.upper().startswith("CWE-") else f"CWE-{value}"
    if plugin_id and plugin_id in ZAP_PLUGIN_TO_CWE:
        return ZAP_PLUGIN_TO_CWE[plugin_id][0]
    return None


def _build_reproduction_step(alert: dict[str, Any]) -> str:
    """Create a short human-readable reproduction hint from ZAP alert fields."""
    method = str(alert.get("method", "GET")).strip().upper()
    url = str(alert.get("url", "")).strip()
    param = str(alert.get("param", "")).strip()
    attack = str(alert.get("attack", "")).strip()

    if not url:
        return attack or "Inspect ZAP alert details."

    parts = [f"{method} {url}"]
    if param:
        parts.append(f"param='{param}'")
    if attack:
        parts.append(f"payload={attack!r}")
    return " | ".join(parts)


def parse_zap_alerts(raw_alerts: list[dict[str, Any]], deduplicate: bool = True) -> list[Finding]:
    """Normalize raw ZAP alert dicts into AegisPen `Finding` models."""
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for alert in raw_alerts:
        plugin_id = str(alert.get("pluginId", "")).strip()
        url = str(alert.get("url", "")).strip()
        param = str(alert.get("param", "")).strip()

        dedup_key = (plugin_id, url, param)
        if deduplicate and dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        risk_label = str(alert.get("risk", "Informational")).strip().lower()
        title = str(alert.get("alert") or alert.get("name") or "Untitled ZAP Alert").strip()

        evidence = Evidence(
            request=str(alert.get("evidence", "")).strip(),
            response=str(alert.get("other", "")).strip(),
            tool_name="owasp_zap",
            reproduction_step=_build_reproduction_step(alert),
        )

        findings.append(
            Finding(
                id=str(uuid.uuid4()),
                title=title,
                url=url,
                parameter=param or None,
                cwe=_normalize_cwe(alert.get("cweid"), plugin_id=plugin_id),
                severity=ZAP_RISK_MAP.get(risk_label, Severity.NONE),
                status=FindingStatus.SUSPECTED,
                evidence=evidence,
                remediation=str(alert.get("solution", "")).strip() or None,
            )
        )

    return findings
