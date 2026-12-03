"""ZAP plugin ID / OWASP category to CWE mapping (owned by Aditya Naidu).

Phase 6 TODO:
- Build a lookup dictionary mapping OWASP ZAP `pluginId` values (and OWASP Top 10 categories)
  to standardized `CWE-XXX` IDs.
- Populate `finding.cwe_id` and `finding.owasp_category` when missing.
"""

from contracts.finding import Finding


def map_finding_cwe(finding: Finding) -> Finding:
    """Populate `cwe_id` and `owasp_category` on `finding`."""
    # TODO (Phase 6): Implement ZAP pluginId -> (CWE, OWASP Top 10) mapping
    raise NotImplementedError("Implement map_finding_cwe() in Phase 6.")
