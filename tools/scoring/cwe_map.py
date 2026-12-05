"""ZAP plugin ID & CWE -> OWASP Top 10 (2021) mapping (owned by Aditya Naidu).

Populates standardized `cwe` on `contracts.Finding` objects and provides
helper lookups to map CWE IDs to OWASP Top 10 (2021) categories.
"""

from typing import Optional

from contracts.finding import Finding

# Common OWASP ZAP plugin IDs triggered on Juice Shop & DVWA -> (CWE ID, OWASP Top 10 2021)
ZAP_PLUGIN_TO_CWE: dict[str, tuple[str, str]] = {
    # A03:2021 - Injection
    "40018": ("CWE-89", "A03:2021-Injection"),               # SQL Injection
    "40019": ("CWE-89", "A03:2021-Injection"),               # SQL Injection - MySQL
    "40020": ("CWE-89", "A03:2021-Injection"),               # SQL Injection - Hypersonic
    "40021": ("CWE-89", "A03:2021-Injection"),               # SQL Injection - Oracle
    "40022": ("CWE-89", "A03:2021-Injection"),               # SQL Injection - PostgreSQL
    "40024": ("CWE-89", "A03:2021-Injection"),               # SQL Injection - SQLite
    "40012": ("CWE-79", "A03:2021-Injection"),               # XSS (Reflected)
    "40014": ("CWE-79", "A03:2021-Injection"),               # XSS (Persistent / Stored)
    "40026": ("CWE-79", "A03:2021-Injection"),               # XSS (DOM Based)
    "90020": ("CWE-78", "A03:2021-Injection"),               # Remote OS Command Injection
    # A01:2021 - Broken Access Control
    "6": ("CWE-22", "A01:2021-Broken Access Control"),       # Path Traversal
    "10202": ("CWE-352", "A01:2021-Broken Access Control"),  # Absence of Anti-CSRF Tokens
    "10098": ("CWE-942", "A01:2021-Broken Access Control"),  # Cross-Domain Misconfiguration (CORS)
    "0": ("CWE-548", "A01:2021-Broken Access Control"),      # Directory Browsing
    # A05:2021 - Security Misconfiguration
    "10038": ("CWE-693", "A05:2021-Security Misconfiguration"),   # CSP Header Not Set
    "10020": ("CWE-1021", "A05:2021-Security Misconfiguration"),  # Anti-clickjacking Header
    "10021": ("CWE-693", "A05:2021-Security Misconfiguration"),   # X-Content-Type-Options Missing
    "10036": ("CWE-200", "A05:2021-Security Misconfiguration"),   # Server Leaks Version Info
    "10037": ("CWE-200", "A05:2021-Security Misconfiguration"),   # Server Leaks X-Powered-By
    # A07:2021 - Identification and Authentication Failures
    "10010": ("CWE-1004", "A07:2021-Identification and Authentication Failures"),  # Cookie No HttpOnly
    "10011": ("CWE-614", "A07:2021-Identification and Authentication Failures"),   # Cookie No Secure
    "10054": ("CWE-1275", "A07:2021-Identification and Authentication Failures"),  # Cookie No SameSite
}

CWE_TO_OWASP: dict[str, str] = {
    cwe_id: owasp_cat for cwe_id, owasp_cat in ZAP_PLUGIN_TO_CWE.values()
}


def owasp_for_cwe(cwe: Optional[str]) -> Optional[str]:
    """Return the OWASP Top 10 (2021) category for a CWE ID, if known."""
    return CWE_TO_OWASP.get(cwe) if cwe else None


def map_finding_cwe(finding: Finding, zap_plugin_id: Optional[str] = None) -> Finding:
    """Populate `finding.cwe` from `zap_plugin_id` if missing."""
    cwe = finding.cwe
    if not cwe and zap_plugin_id and zap_plugin_id in ZAP_PLUGIN_TO_CWE:
        cwe = ZAP_PLUGIN_TO_CWE[zap_plugin_id][0]
    return finding.model_copy(update={"cwe": cwe})
