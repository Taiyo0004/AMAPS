# Security Tooling & Lab (`tools/` & `lab/`)

**Owner:** Aditya Naidu (Security Tooling & Lab Lead)

Hey team — this branch sets up my layer of AegisPen (**Layer 4: Tool Gateway** and **Layer 5: Isolated Docker Lab**), along with starter shared Pydantic models in `contracts/` and offline test mocks so we can all develop in parallel without blocking each other.

---

## What I Own in This Branch

* **`docker-compose.yml` (Lab services):** Runs **OWASP ZAP** (daemon mode), **OWASP Juice Shop**, and **DVWA** on an isolated Docker bridge network (`lab_net` with `internal: true` so the scanner and targets have zero internet access).
* **`tools/scope.py`:** The scope and policy engine. Validates every URL, port, scheme, banned action, and human-approval flag before any tool executes.
* **`tools/gateway.py`:** The **single entry point** (`ToolGateway`) for all security tools. Every call automatically runs `check_scope()` first and emits an `AgentEvent`.
* **`tools/recon/`:** Passive recon wrappers — Playwright crawler (`crawler.py`), HTTPX tech fingerprinter (`fingerprint.py`), and ZAP Spider / AJAX Spider (`zap_spider.py`).
* **`tools/zap/`:** HTTPX wrapper for the OWASP ZAP REST API (`client.py`), narrow scan policies (`policies/`), and alert normalizer (`parser.py`) that converts raw ZAP JSON into `contracts.Finding`.
* **`tools/evidence.py`:** Persists raw HTTP requests, responses, and Playwright screenshots to `EVIDENCE_DIR` (`./data/evidence/<assessment_id>/<finding_id>/`) and returns a `contracts.Evidence` object.
* **`tools/scoring/`:** CWE mapping (`cwe_map.py`) and CVSS v4.0 base score calculation (`cvss.py`).
* **`lab/`:** Ground-truth vulnerability lists (`ground_truth/juice_shop.yaml`, `ground_truth/dvwa.yaml`) for Phase 7 precision/recall evaluation, plus `scope_tests.yaml` for 100% out-of-scope blocking verification.
* **`tests/tools/` & `tests/conftest.py`:** Unit tests and `FakeZapClient` / `mock_gateway` fixtures so CI and local tests run offline without Docker.

---

## Quick Start: Running the Lab Locally

1. Copy `.env.example` to `.env` (never commit `.env`):
   ```bash
   cp .env.example .env
   ```
2. Start the isolated lab containers:
   ```bash
   docker compose up -d zap juice-shop dvwa
   ```
3. Local dev URLs (bound to `127.0.0.1` only):
   * **OWASP Juice Shop:** `http://localhost:3000` (inside Docker: `http://juice-shop:3000`)
   * **DVWA:** `http://localhost:8081` (inside Docker: `http://dvwa:80`)
   * **OWASP ZAP API:** `http://localhost:8080` (inside Docker: `http://zap:8080`)
4. Install Python dependencies and run my unit tests offline:
   ```bash
   pip install -e ".[dev]"
   playwright install chromium
   pytest tests/tools
   ```

---

## How to Integrate With My Code

> **Important rule:** Please **do not** import from `tools.zap` or `tools.recon` directly. Always go through `tools.gateway.ToolGateway` (or `tools.scope.check_scope`) so no tool call can ever bypass the scope engine or audit log.

### For Abhishek (`agents/` — LangGraph Nodes)

Initialize one `ToolGateway` per assessment (or pass it into your graph/nodes) using the `ScopePolicy` from `AssessmentState` and Animesh's audit-log callback:

```python
from contracts.target import ScopePolicy
from tools.gateway import ScopeViolationError, ToolGateway

policy = ScopePolicy(
    allowed_hosts=["juice-shop", "dvwa", "localhost"],
    allowed_ports=[80, 3000, 8081],
    allow_active_scans=False,  # Flip to True ONLY after human approval interrupt resumes
)

gateway = ToolGateway(
    assessment_id="run-001",
    policy=policy,
    on_event=audit_log_callback,  # Optional callback(AgentEvent) -> None
)

# 1. Passive Recon (Recon Agent)
try:
    tech = await gateway.run_fingerprint("http://juice-shop:3000")
    surface = await gateway.run_playwright_crawl("http://juice-shop:3000")
    urls = await gateway.run_zap_spider("http://juice-shop:3000", use_ajax=True)
except ScopeViolationError as err:
    # Blocked target — log err.decision and stop this branch of the graph
    ...

# 2. Active Scan (Run Tools node — ONLY after human approves)
gateway.policy.allow_active_scans = True
findings = await gateway.run_zap_active_scan(
    target_url="http://juice-shop:3000/rest/user/login",
    policy_name="sqli_light",
)

# 3. Risk Scoring (Risk Scoring node — ONLY on confirmed findings)
enriched = [
    gateway.enrich_finding(f, cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N")
    for f in findings
]
```

**Testing your agents without Docker/ZAP:** Import `FakeZapClient` (or use the `mock_gateway` pytest fixture) from `tests/conftest.py`. It returns realistic `Finding` objects matching `contracts/finding.py` completely offline.

---

### For Animesh (`api/`, `ui/`, `reports/`)

1. **Pre-flight scope check in FastAPI (`api/routes/assessments.py`):**
   Before starting `runner.py`, validate the submitted target so blocked targets never start a graph run:
   ```python
   from tools.scope import check_scope

   decision = check_scope(
       target_url=target.base_url,
       action="assessment_start",
       policy=scope_policy,
   )
   if not decision.allowed:
       # Save rejection to audit log and return 403
       ...
   ```
2. **Audit log hook:** Pass your DB audit writer function into `ToolGateway(..., on_event=write_agent_event)` when `runner.py` starts a run. Every allowed and blocked tool call emits a `contracts.AgentEvent`.
3. **Reading evidence in Streamlit & WeasyPrint reports:** `tools/evidence.py` writes `request.txt`, `response.txt`, and `screenshot.png` under `EVIDENCE_DIR/<assessment_id>/<finding_id>/` and puts the exact relative/POSIX path into `finding.evidence.screenshot_path`. Mount `./data/evidence:/app/data/evidence` on the `api` (and `ui` if needed) container in `docker-compose.yml`.
4. **Docker networking:** When you add `api`, `ui`, and `db` to `docker-compose.yml`, put `ui` and `db` on `app_net` only, and put `api` on **both** `app_net` and `lab_net` (there is a commented template ready in `docker-compose.yml`).

---

## Shared Files Note

I added starter Pydantic schemas in `contracts/` (`target.py`, `plan.py`, `finding.py`, `events.py`, `report.py`) so `tools/` has real types to import right away. Let's review and lock those fields together in Week 4 before merging to `main` — after that, we only change `contracts/` together.
