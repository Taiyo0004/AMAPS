# AegisPen

AegisPen is a safety-first, LangGraph-based penetration testing system for authorized
targets in an isolated Docker lab.

## Abhishek Pal's initial work

This branch contains the initial AI orchestration layer:

- shared Pydantic contracts
- `AssessmentState`
- a mock LangGraph pipeline
- scope and approval gates
- bounded verifier re-test logic
- prompt-injection guards
- agent unit tests

Agents call `tools/gateway.py` only. They never call ZAP or Playwright directly.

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
