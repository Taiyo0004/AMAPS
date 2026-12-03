"""Evidence Capture & Storage (owned by Aditya Naidu).

Phase 5 TODO:
- Create directory `<base_dir>/<assessment_id>/<finding_id>/`.
- Save `request.txt`, `response.txt`, and `screenshot.png` (when provided).
- Return a `contracts.finding.Evidence` object with the saved `screenshot_path`.
"""

from pathlib import Path
from typing import Optional

from contracts.finding import Evidence


class EvidenceStore:
    def __init__(self, base_dir: str = "./data/evidence") -> None:
        self.base_dir = Path(base_dir)

    def save(
        self,
        assessment_id: str,
        finding_id: str,
        tool_name: str,
        request_raw: str = "",
        response_raw: str = "",
        screenshot_bytes: Optional[bytes] = None,
        reproduction_step: Optional[str] = None,
    ) -> Evidence:
        """Write raw evidence files to disk and return an `Evidence` model."""
        # TODO (Phase 5): Implement disk persistence and return Evidence(...)
        raise NotImplementedError("Implement EvidenceStore.save() in Phase 5.")
