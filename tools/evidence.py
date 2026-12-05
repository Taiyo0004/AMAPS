"""Evidence Capture & Storage (owned by Aditya Naidu).

Persists raw HTTP requests, HTTP responses, and Playwright screenshots to:
    <base_dir>/<assessment_id>/<finding_id>/
        ├── request.txt
        ├── response.txt
        └── screenshot.png

Returns a `contracts.finding.Evidence` model matching the shared schema.
"""

import re
from pathlib import Path
from typing import Optional

from contracts.finding import Evidence

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_segment(value: str) -> str:
    """Sanitize path segments to prevent directory traversal (`../`)."""
    cleaned = _SAFE_ID_RE.sub("_", value.strip()).strip(".")
    if not cleaned:
        raise ValueError(f"Invalid path segment: {value!r}")
    return cleaned


class EvidenceStore:
    """Writes per-finding evidence artifacts to disk under `base_dir`."""

    def __init__(self, base_dir: str = "./data/evidence") -> None:
        self.base_dir = Path(base_dir)

    def save(
        self,
        assessment_id: str,
        finding_id: str,
        tool_name: str,
        request: str = "",
        response: str = "",
        screenshot_bytes: Optional[bytes] = None,
        reproduction_step: str = "",
    ) -> Evidence:
        """Write evidence files to disk and return a typed `Evidence` contract."""
        safe_assessment = _safe_segment(assessment_id)
        safe_finding = _safe_segment(finding_id)

        target_dir = self.base_dir / safe_assessment / safe_finding
        target_dir.mkdir(parents=True, exist_ok=True)

        if request:
            (target_dir / "request.txt").write_text(request, encoding="utf-8")
        if response:
            (target_dir / "response.txt").write_text(response, encoding="utf-8")

        screenshot_path: Optional[str] = None
        if screenshot_bytes:
            img_file = target_dir / "screenshot.png"
            img_file.write_bytes(screenshot_bytes)
            screenshot_path = img_file.as_posix()

        return Evidence(
            request=request,
            response=response,
            screenshot_path=screenshot_path,
            tool_name=tool_name,
            reproduction_step=reproduction_step or "Replay captured HTTP request.",
        )
