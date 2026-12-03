# AegisPen

AegisPen is a student project prototype for organizing security checks on websites that
the team owns or has permission to test. It is intended for practice websites, such as
OWASP Juice Shop or DVWA, running in an isolated lab.

## The idea in simple words

AegisPen divides a security check into two teams:

- **Red Team** plans checks and looks for possible security weaknesses.
- **Blue Team** reviews the supplied evidence and records possible defenses.

The Red Team works first and passes its results to the Blue Team. If the Blue Team says
the evidence is weak, it can ask Red to repeat the test. The workflow allows at most two
retests. At the end, a joint step combines the findings and defense records.

LangGraph connects these steps. Think of it as a flowchart that moves shared information
from one step to the next.

```mermaid
flowchart LR
    subgraph red_team["RED TEAM - plans and checks"]
        P[Make a test plan] --> R[Reconnaissance] --> S[Select tests]
        S --> G{In scope and approved?}
        G -->|yes| A[Analyze mock results]
    end
    G -->|no| STOP[Stop assessment]

    subgraph blue_team["BLUE TEAM - reviews and advises"]
        V[Review supplied verification results] --> D[Prepare defense records]
    end

    A --> V --> D --> Q{Retest requested?}
    Q -->|yes, at most 2 times| A
    Q -->|no| J[Build combined report data]
```

## How one assessment flows

1. **Plan:** The Red planner creates a passive reconnaissance plan.
2. **Check scope:** The workflow stops if the supplied scope decision says the target is
   not allowed. Active tests also need approval.
3. **Recon and select:** Red collects information about the lab app and selects tests
   from the plan.
4. **Analyze:** Red passes findings and tool results to the next step.
5. **Verify:** Blue reviews the verification results supplied to the workflow. Weak
   evidence can trigger up to two retests.
6. **Prepare defenses:** Confirmed findings are turned into Blue defense records.
7. **Report:** The joint reporter combines Red findings and Blue defense records into
   structured report data.

## What each program does

| Step | Team | Purpose | Program |
|---|---|---|---|
| Planner | Red | Creates the starting test plan. | `agents/nodes/planning.py` |
| Recon | Red | Represents collecting information about the lab app. | `agents/nodes/recon.py` |
| Test selector | Red | Selects tests from the plan. | `agents/nodes/test_selection.py` |
| Analyst | Red | Passes Red findings and tool results to the next step. | `agents/nodes/analysis.py` |
| Verifier | Blue | Uses supplied verification results and may request a retest. | `agents/nodes/verification.py` |
| Defense advisor | Blue | Records risk and remediation details for confirmed findings. | `agents/nodes/defense.py` |
| Reporter | Joint | Combines Red and Blue information. | `agents/nodes/reporting.py` |

## Where to find things

| Path | What it contains |
|---|---|
| `agents/graph.py` | Connects the Red Team, Blue Team, scope/approval gate, retest route, and reporter. |
| `agents/nodes/` | The individual workflow steps listed above. |
| `agents/state.py` | Shared assessment information passed between steps. |
| `agents/guards.py` | Helpers for detecting and removing suspicious instructions from untrusted text. |
| `agents/llm.py` | Chat-model interface and a mock model used for development. |
| `contracts/` | Data formats for targets, plans, findings, events, defenses, and reports. |
| `tests/agents/` | Tests for workflow routing and safety helpers. |

Some useful terms:

- **Assessment state** is like a shared notebook that workflow steps read and update.
- **Finding** is a possible or confirmed security issue, with its evidence and details.
- **Defense record** stores risk and remediation information for a confirmed finding.
- **Activity event** records which team performed a workflow step.
- **Report data** is structured output for a future report; it is not a PDF.

## Current status: workflow prototype

The project has the Red/Blue workflow structure, shared data formats, scope and approval
checks, team-labelled activity events, retest routing, and automated tests. However, the
teams are currently **mock workflow stages**, not fully working autonomous attacker and
defender agents.

Not implemented yet:

- **Live scanning:** Recon and analysis return mock data. OWASP ZAP, Playwright, and a
  real tool gateway are not connected.
- **Independent verification:** Blue uses verification results supplied in the workflow
  state. It does not independently prove a vulnerability is real.
- **Automatic fixes:** Defense records copy remediation details supplied with a
  finding. They do not generate code patches, WAF rules, or security headers.
- **Dashboard and PDF:** There is no Streamlit dashboard or PDF renderer. The workflow
  creates structured report data only.

There is not yet a command to launch a dashboard or scan a website. At this stage, run
the tests to see that the mock workflow behaves as expected.

## Set up and run the tests

Open PowerShell in the project folder and run:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest
```

The tests check that an allowed assessment follows the workflow, an out-of-scope
assessment stops, active tests need approval, weak evidence is retested no more than
twice, and confirmed findings appear in Blue defense/report data.

## Safety rules

Only test applications that you own or have clear permission to test. Use an isolated
lab with deliberately vulnerable applications, such as OWASP Juice Shop or DVWA. Never
use this prototype to test public or third-party websites. The workflow must stop when
scope is not allowed, and every active test must have approval.
