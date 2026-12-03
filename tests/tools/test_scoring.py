"""Tests for tools/scoring/cwe_map.py and tools/scoring/cvss.py."""

from contracts.finding import Finding
from tools.scoring.cwe_map import map_finding_cwe


def test_map_finding_cwe_from_plugin_id() -> None:
    finding = Finding(
        finding_id="f-1",
        title="SQL Injection",
        url="http://dvwa:80/vulnerabilities/sqli/",
        zap_plugin_id="40018",
    )
    mapped = map_finding_cwe(finding)
    assert mapped.cwe_id == "CWE-89"
    assert mapped.owasp_category == "A03:2021-Injection"
