"""Tests for tools/zap/parser.py."""

from contracts.finding import FindingStatus, Severity
from tools.zap.parser import parse_zap_alerts


def test_parse_zap_alerts_maps_fields() -> None:
    raw = [
        {
            "pluginId": "40018",
            "alert": "SQL Injection",
            "risk": "High",
            "method": "POST",
            "url": "http://juice-shop:3000/rest/user/login",
            "param": "email",
            "cweid": "89",
            "solution": "Use prepared statements",
            "attack": "' OR 1=1--",
            "evidence": "SQLITE_ERROR",
        }
    ]
    findings = parse_zap_alerts(raw)
    assert len(findings) == 1
    f = findings[0]
    assert f.title == "SQL Injection"
    assert f.cwe == "CWE-89"
    assert f.severity == Severity.HIGH
    assert f.status == FindingStatus.SUSPECTED
    assert f.evidence is not None
    assert f.evidence.tool_name == "owasp_zap"
    assert "POST http://juice-shop:3000/rest/user/login" in f.evidence.reproduction_step
