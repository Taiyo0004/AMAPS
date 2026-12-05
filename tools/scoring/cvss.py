"""CVSS v4.0 base score calculation (owned by Aditya Naidu).

Uses the official `cvss` Python package (`CVSS4`) when installed, with baseline
CVSS v4.0 vectors per common CWE so findings can be scored automatically.
"""

from typing import Optional

from contracts.finding import Finding, Severity

DEFAULT_CVSS4_BY_CWE: dict[str, tuple[str, float]] = {
    "CWE-89": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", 9.3),   # SQLi
    "CWE-78": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),   # OS Cmd Injection
    "CWE-79": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", 5.1),   # XSS
    "CWE-22": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 8.7),   # Path Traversal
    "CWE-352": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", 5.1),  # CSRF
    "CWE-693": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", 6.9),  # Missing Security Header
    "CWE-1021": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", 5.1), # Clickjacking
    "CWE-200": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 6.9),  # Info Leak
    "CWE-1004": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 5.1), # Cookie No HttpOnly
}


def severity_from_cvss(score: float) -> Severity:
    """Convert numeric CVSS score (0.0-10.0) into AegisPen `Severity` enum."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.NONE


def compute_cvss4_score(vector: str) -> float:
    """Calculate the CVSS v4.0 base score for a valid vector string."""
    try:
        from cvss import CVSS4  # type: ignore[import-untyped]

        return float(CVSS4(vector).base_score)
    except ImportError:
        for known_vec, known_score in DEFAULT_CVSS4_BY_CWE.values():
            if vector == known_vec:
                return known_score
        raise ImportError(
            "Install the `cvss` package (`pip install cvss`) to compute arbitrary CVSS v4.0 vectors."
        )


def score_finding(finding: Finding, vector: Optional[str] = None) -> Finding:
    """Compute and attach CVSS v4.0 base score and severity to `finding`."""
    resolved_vector = vector
    if not resolved_vector and finding.cwe and finding.cwe in DEFAULT_CVSS4_BY_CWE:
        resolved_vector = DEFAULT_CVSS4_BY_CWE[finding.cwe][0]

    if not resolved_vector:
        return finding

    base_score = compute_cvss4_score(resolved_vector)
    return finding.model_copy(
        update={
            "cvss_score": base_score,
            "severity": severity_from_cvss(base_score),
        }
    )
