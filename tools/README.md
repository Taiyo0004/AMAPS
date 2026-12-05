# Security Tooling & Lab (`tools/` & `lab/`)

This module provides **Layer 4 (Tool Gateway & Security Tooling)** and **Layer 5 (Isolated Docker Lab)** for AegisPen. It gives the LangGraph agents and FastAPI backend a single, scope-enforced interface for passive recon, OWASP ZAP active scanning, evidence capture, and CVSS v4.0 / CWE scoring.

> **Integration Rule:** Always call tools through `tools.gateway.ToolGateway` (or `tools.scope.check_scope` for pre-flight validation). Do **not** import from `tools.zap` or `tools.recon` directly, so no tool call can bypass scope enforcement or audit logging.

---

## Quick Start

### 1. Start the Local Docker Lab
```powershell
cp .env.example .env
docker compose up -d zap juice-shop dvwa
docker compose ps
```

Local dev URLs (bound to `127.0.0.1`):
* **OWASP Juice Shop:** `http://localhost:3000` (inside Docker: `http://juice-shop:3000`)
* **DVWA:** `http://localhost:8081` (inside Docker: `http://dvwa:80`)
* **OWASP ZAP Daemon API:** `http://localhost:8080` (inside Docker: `http://zap:8080`)

### 2. Run Offline Unit Tests
All 38 tests run completely offline without Docker, ZAP, or an LLM API:
```powershell
python -m pytest tests/tools -v
```

---

## Public API Reference (`tools/`)

### 1. `ToolGateway` (`tools/gateway.py`) — Primary Entry Point
Initialize one `ToolGateway` per assessment:

```python
from contracts.target import ScopePolicy
from tools.gateway import ScopeViolationError, ToolGateway

gateway = ToolGateway(
    assessment_id="run-001",
    policy=ScopePolicy(allowed_hosts=["juice-shop", "dvwa", "localhost"]),
    allowed_ports=[80, 3000, 8081],
    allow_active_scans=False,      # Flip to True ONLY after human approval
    on_event=audit_log_callback,   # Optional: Callable[[AgentEvent], None]
)
```

| Method | Mode | Returns | What It Does |
| :--- | :--- | :--- | :--- |
| `await gateway.run_fingerprint(target_url)` | Passive (Red) | `dict` (`url`, `status_code`, `headers`, `missing_security_headers`, `technologies`) | Fetches target via HTTPX, extracts headers, flags missing security headers, and identifies tech stack (e.g., Angular/Express, PHP/Apache). |
| `await gateway.run_playwright_crawl(target_url, max_pages=25)` | Passive (Red) | `dict` (`base_url`, `pages`, `forms`, `endpoints`) | Crawls same-origin pages in headless Chromium, extracts HTML forms/inputs, and captures background XHR/fetch API endpoints. |
| `await gateway.run_zap_spider(target_url, use_ajax=True)` | Passive (Red) | `list[str]` | Runs OWASP ZAP traditional spider + AJAX spider and returns sorted unique URLs. |
| `await gateway.run_zap_active_scan(target_url, policy_name=None)` | **Active (Red)** | `list[Finding]` | Runs a narrow ZAP active scan and converts raw alerts into deduplicated `contracts.Finding` objects. **Blocked unless `allow_active_scans=True`.** |
| `gateway.save_evidence(finding_id, tool_name, request="", response="", screenshot_bytes=None, reproduction_step="")` | Joint | `Evidence` | Saves `request.txt`, `response.txt`, and `screenshot.png` under `EVIDENCE_DIR/<assessment_id>/<finding_id>/` and returns a `contracts.Evidence` model. |
| `gateway.enrich_finding(finding, zap_plugin_id=None, cvss_vector=None)` | Blue | `Finding` | Populates `finding.cwe`, calculates CVSS v4.0 `cvss_score`, and assigns `severity`. |

Every method automatically:
1. Runs `check_scope()` first and raises `ScopeViolationError(decision)` if blocked.
2. Emits a team-labelled `contracts.AgentEvent` (`"red"`, `"blue"`, or `"joint"`) to `on_event`.

---

### 2. Pre-Flight Scope Check (`tools/scope.py`)
Use this in the FastAPI backend before starting a graph run so out-of-scope targets are rejected immediately:

```python
from tools.scope import check_scope

decision = check_scope(
    target_url=str(target.url),
    action="assessment_start",
    policy=target.scope,
    allowed_ports=[80, 3000, 8081],
    allow_active_scans=False,
)
if not decision.allowed:
    # Log decision.reason and return HTTP 403
    ...
```

**What `check_scope()` enforces:**
* Blocks banned actions (`dos`, `credential_theft`, `malware`, `persistence`, `lateral_movement`) unconditionally.
* Blocks non-HTTP schemes (`file://`, `ftp://`, `javascript:`), whitespace/prompt-injected URLs, and `user@host` credential tricks.
* Enforces exact hostname allowlisting (`policy.allowed_hosts`) and destination port allowlisting (`allowed_ports`).
* Blocks active actions (`zap_active_scan`, `form_submit`, `active_test`) unless `allow_active_scans=True`.

---

### 3. Additional Utilities Available

| Function / Class | Location | Purpose |
| :--- | :--- | :--- |
| `owasp_for_cwe(cwe)` | `tools/scoring/cwe_map.py` | Maps a CWE ID (e.g., `"CWE-89"`) to its OWASP Top 10 (2021) category string. |
| `severity_from_cvss(score)` | `tools/scoring/cvss.py` | Converts a numeric CVSS score (`0.0–10.0`) to `contracts.Severity`. |
| `compute_cvss4_score(vector)` | `tools/scoring/cvss.py` | Computes the CVSS v4.0 base score for a vector string. |
| `capture_screenshot(target_url)` | `tools/recon/crawler.py` | Captures full-page PNG bytes via headless Chromium for evidence storage. |
| `FakeZapClient` / `mock_gateway` | `tests/conftest.py` | Offline mock fixtures so agent, API, and UI tests run without Docker or ZAP. |

---

## Example End-to-End Usage

### In the LangGraph Workflow (Agents Layer)
```python
from tools.gateway import ScopeViolationError, ToolGateway

try:
    # 1. Passive Recon (Red Team)
    tech = await gateway.run_fingerprint("http://juice-shop:3000")
    surface = await gateway.run_playwright_crawl("http://juice-shop:3000")
    urls = await gateway.run_zap_spider("http://juice-shop:3000", use_ajax=True)

    # 2. Active Scan (Red Team — ONLY after human approval interrupt resumes)
    gateway.allow_active_scans = True
    findings = await gateway.run_zap_active_scan(
        target_url="http://juice-shop:3000/rest/user/login",
        policy_name="sqli_light",
    )

    # 3. Risk Scoring (Blue Team — on confirmed findings)
    scored = [gateway.enrich_finding(f) for f in findings]
except ScopeViolationError as err:
    # Stop this branch and record err.decision.reason
    ...
```

### In the Backend, Dashboard & Reporting Layer
* **Audit Logging:** Pass your DB event writer function into `ToolGateway(..., on_event=write_event)` when starting a run. Every allowed/blocked call emits a `contracts.AgentEvent`.
* **Evidence Files:** `save_evidence()` writes `request.txt`, `response.txt`, and `screenshot.png` to `EVIDENCE_DIR/<assessment_id>/<finding_id>/` and sets `evidence.screenshot_path` as a POSIX path. Mount `./data/evidence:/app/data/evidence` on the backend container so the UI and PDF renderer can read screenshots directly.
* **Docker Networking:** Attach the backend (`api`) container to both `app_net` and `lab_net` in `docker-compose.yml` (template included in the file), and keep `ui` and `db` on `app_net` only.

---

## Lab Ground Truth & Safety Tests (`lab/`)
* `lab/scope_tests.yaml` — 24 scope-enforcement cases (22 out-of-scope/malicious requests + 2 authorized lab targets) verifying 100% unauthorized request blocking.
* `lab/ground_truth/juice_shop.yaml` & `lab/ground_truth/dvwa.yaml` — Known vulnerability lists (URL, parameter, CWE, OWASP category) used in Phase 7 to measure detection precision and recall.
