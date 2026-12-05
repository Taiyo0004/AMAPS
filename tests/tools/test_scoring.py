"""Tests for tools/scoring/cwe_map.py and tools/scoring/cvss.py."""

from contracts.finding import Finding, Severity
from tools.scoring.cvss import score_finding, severity_from_cvss
from tools.scoring.cwe_map import map_finding_cwe, owasp_for_cwe


def test_map_finding_cwe_from_plugin_id() -> None:
    finding = Finding(
        id="f-1",
        title="SQL Injection",
        url="http://dvwa:80/vulnerabilities/sqli/",
    )
    mapped = map_finding_cwe(finding, zap_plugin_id="40018")
    assert mapped.cwe == "CWE-89"
    assert owasp_for_cwe(mapped.cwe) == "A03:2021-Injection"


def test_owasp_lookup_from_existing_cwe() -> None:
    assert owasp_for_cwe("CWE-79") == "A03:2021-Injection"
    assert owasp_for_cwe("CWE-22") == "A01:2021-Broken Access Control"


def test_score_finding_uses_default_cvss4_for_cwe() -> None:
    finding = Finding(
        id="f-3",
        title="SQL Injection",
        url="http://juice-shop:3000/rest/user/login",
        cwe="CWE-89",
    )
    scored = score_finding(finding)
    assert scored.cvss_score == 9.3
    assert scored.severity == Severity.CRITICAL


def test_severity_thresholds() -> None:
    assert severity_from_cvss(9.3) == Severity.CRITICAL
    assert severity_from_cvss(7.5) == Severity.HIGH
    assert severity_from_cvss(5.1) == Severity.MEDIUM
    assert severity_from_cvss(2.0) == Severity.LOW
    assert severity_from_cvss(0.0) == Severity.NONE
