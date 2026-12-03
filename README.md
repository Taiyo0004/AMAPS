# AegisPen

AegisPen is a safety-first, LangGraph-based penetration testing system for authorized
targets in an isolated Docker lab.

## Abhishek Pal's initial work

This branch contains a mock AI orchestration layer with Red Team and Blue Team stages:

- shared Pydantic contracts
- `AssessmentState`
- nested LangGraph `red_team` and `blue_team` subgraphs for planning, reconnaissance,
  analysis, evidence review, and defense records
- a scope gate and an approval check for every selected active test
- a bounded verifier re-test loop (at most two re-tests)
- team-labelled activity events and a report-data contract containing both sides
- prompt-injection guards
- agent unit tests

Agents call `tools/gateway.py` only. They never call ZAP or Playwright directly.
The current branch does not yet include that gateway, live ZAP/Playwright integrations,
a Streamlit dashboard, or PDF rendering. The graph and report data are mock scaffolding,
and Blue Team defense fields are populated only from supplied, verified findings.

## Team map

```mermaid
flowchart LR
    subgraph red_team["RED TEAM — plans and tests"]
        P[Planner] --> R[Recon] --> S[Test selector]
        S --> G{Scope and approval gate}
        G -->|allowed| A[Analysis — mock results]
    end

    subgraph blue_team["BLUE TEAM — reviews and advises"]
        V[Evidence review]
        D[Defense records]
        V --> D
    end

    A --> V
    V -->|weak evidence — up to 2 retests| A
    D --> J[Joint report data]

    classDef red fill:#ffe5e5,stroke:#c62828,stroke-width:2px
    classDef blue fill:#e3f2fd,stroke:#1565c0,stroke-width:2px
    classDef gate fill:#fff8e1,stroke:#ef6c00,stroke-width:2px
    classDef joint fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px
    class P,R,S,A red
    class V,D blue
    class G gate
    class J joint
```

In activity events, check the `team` field: `red`, `blue`, or `joint`. These are
sequential workflow stages, not live autonomous attacker/defender agents yet.

## Development setup

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest
```

## Safety boundary

AegisPen is intended only for the lab targets owned by this project:

- OWASP Juice Shop
- OWASP DVWA
- other explicitly authorized deliberately vulnerable applications

The scope gate must permit every target and every tool operation. An approval gate is
required before active, state-changing, or otherwise risky testing.
