"""End-to-end Blue Team Defense enrichment test (CWE + CVSS v4.0 + OWASP + BlueDefense).

Demonstrates how the Blue Team Defense Advisor node (`agents/nodes/defense.py`) uses:
1. `gateway.enrich_finding(finding, zap_plugin_id=...)`
2. `owasp_for_cwe(finding.cwe)`

Builds `contracts.defense.BlueDefense` records and saves the result to
`data/defense_output.json` so you can inspect the exact JSON output.
"""

import json
from pathlib import Path

from contracts.defense import BlueDefense
from contracts.events import AgentEvent
from contracts.finding import Evidence, Finding, FindingStatus, Severity
from contracts.target import ScopePolicy
from tools.gateway import ToolGateway
from tools.scoring.cwe_map import owasp_for_cwe

OUTPUT_DIR = Path(__file__).resolve().parents[2] / "data"


def test_blue_team_enrichment_and_save_json() -> None:
    events: list[AgentEvent] = []
    policy = ScopePolicy(allowed_hosts=["juice-shop", "dvwa"])
    gw = ToolGateway(
        assessment_id="defense-demo-001",
        policy=policy,
        on_event=events.append,
    )

    # Simulated confirmed findings handed off by the Verification agent
    confirmed_inputs: list[tuple[Finding, str | None]] = [
        (
            Finding(
                id="find-sqli-1",
                title="SQL Injection in Login",
                url="http://juice-shop:3000/rest/user/login",
                parameter="email",
                status=FindingStatus.CONFIRMED,
                remediation="Use parameterized queries / prepared statements.",
                evidence=Evidence(
                    request="POST /rest/user/login email=' OR 1=1--",
                    response="HTTP/1.1 200 OK (admin JWT returned)",
                    tool_name="owasp_zap",
                    reproduction_step="POST http://juice-shop:3000/rest/user/login | param='email'",
                ),
            ),
            "40018",  # ZAP SQLi plugin ID -> CWE-89
        ),
        (
            Finding(
                id="find-xss-2",
                title="Reflected Cross-Site Scripting",
                url="http://dvwa:80/vulnerabilities/xss_r/",
                parameter="name",
                cwe="CWE-79",
                status=FindingStatus.CONFIRMED,
                remediation="HTML-encode untrusted output and set a strict Content-Security-Policy.",
            ),
            None,
        ),
        (
            Finding(
                id="find-csp-3",
                title="Content Security Policy (CSP) Header Not Set",
                url="http://juice-shop:3000/",
                status=FindingStatus.CONFIRMED,
                remediation="Add a strict Content-Security-Policy HTTP response header.",
            ),
            "10038",  # ZAP Missing CSP plugin ID -> CWE-693
        ),
    ]

    enriched_findings: list[Finding] = []
    blue_defenses: list[BlueDefense] = []
    owasp_categories: dict[str, str | None] = {}

    for finding, plugin_id in confirmed_inputs:
        enriched = gw.enrich_finding(finding, zap_plugin_id=plugin_id)
        owasp_cat = owasp_for_cwe(enriched.cwe)

        enriched_findings.append(enriched)
        owasp_categories[enriched.id] = owasp_cat

        blue_defenses.append(
            BlueDefense(
                finding_id=enriched.id,
                cwe=enriched.cwe,
                cvss_score=enriched.cvss_score,
                severity=enriched.severity,
                remediation=enriched.remediation,
                security_headers=["Content-Security-Policy"] if enriched.cwe == "CWE-693" else [],
            )
        )

    output = {
        "assessment_id": gw.assessment_id,
        "enriched_findings": [f.model_dump(mode="json") for f in enriched_findings],
        "owasp_categories": owasp_categories,
        "blue_defenses": [d.model_dump(mode="json") for d in blue_defenses],
        "events": [e.model_dump(mode="json") for e in events],
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    out_file = OUTPUT_DIR / "defense_output.json"
    out_file.write_text(json.dumps(output, indent=2), encoding="utf-8")

    # Assertions verifying CWE, CVSS v4.0, Severity, OWASP Top 10, and Blue Team events
    assert out_file.exists()
    assert enriched_findings[0].cwe == "CWE-89"
    assert enriched_findings[0].cvss_score == 9.3
    assert enriched_findings[0].severity == Severity.CRITICAL
    assert owasp_categories["find-sqli-1"] == "A03:2021-Injection"

    assert enriched_findings[1].cwe == "CWE-79"
    assert enriched_findings[1].cvss_score == 5.3
    assert enriched_findings[1].severity == Severity.MEDIUM
    assert owasp_categories["find-xss-2"] == "A03:2021-Injection"

    assert enriched_findings[2].cwe == "CWE-693"
    assert owasp_categories["find-csp-3"] == "A05:2021-Security Misconfiguration"

    assert len(events) == 3
    assert all(e.team == "blue" for e in events)
