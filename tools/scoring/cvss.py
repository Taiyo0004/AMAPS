"""CVSS v4.0 base score calculation (owned by Aditya Naidu).

Phase 6 TODO:
- Parse a CVSS v4.0 vector string using the `cvss` Python library (`from cvss import CVSS4`).
- Compute `base_score` (0.0 - 10.0) and map it to `contracts.finding.Severity`
  (None/Info, Low, Medium, High, Critical).
- Return an updated `Finding` with `cvss_vector`, `cvss_score`, and `severity` populated.
"""

from typing import Optional

from contracts.finding import Finding


def score_finding(finding: Finding, vector: Optional[str] = None) -> Finding:
    """Compute and attach CVSS v4.0 base score and severity to `finding`."""
    # TODO (Phase 6): Implement CVSS v4.0 scoring
    raise NotImplementedError("Implement score_finding() in Phase 6.")
