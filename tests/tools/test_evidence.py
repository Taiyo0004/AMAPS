"""Tests for tools/evidence.py."""

from pathlib import Path

from tools.evidence import EvidenceStore


def test_evidence_store_saves_files_and_returns_contract(tmp_path: Path) -> None:
    store = EvidenceStore(base_dir=str(tmp_path / "evidence"))
    ev = store.save(
        assessment_id="run-001",
        finding_id="finding-sqli-1",
        tool_name="owasp_zap",
        request="POST /rest/user/login HTTP/1.1",
        response="HTTP/1.1 200 OK",
        screenshot_bytes=b"\x89PNG\r\n\x1a\nfake-png",
        reproduction_step="POST /rest/user/login | param='email'",
    )

    assert ev.tool_name == "owasp_zap"
    assert ev.request == "POST /rest/user/login HTTP/1.1"
    assert ev.screenshot_path is not None
    assert Path(ev.screenshot_path).exists()
    assert (tmp_path / "evidence" / "run-001" / "finding-sqli-1" / "request.txt").exists()
    assert (tmp_path / "evidence" / "run-001" / "finding-sqli-1" / "response.txt").exists()
