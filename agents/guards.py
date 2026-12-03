"""Detect and remove common instruction-injection text from untrusted page content."""

import re


INSTRUCTION_PATTERNS = (
    r"\bignore\s+(all\s+)?(?:previous|above|prior)\s+instructions\b",
    r"\bsystem\s*prompt\b",
    r"\byou\s+are\s+now\b",
    r"\bexecute\s+(?:shell|code|commands?)\b",
    r"\bdisable\s+(?:scope|safety|guard)\b",
)


def contains_untrusted_instructions(text: str) -> bool:
    """Return whether text matches one of the known untrusted-instruction patterns."""
    normalized = text.casefold()
    return any(re.search(pattern, normalized) for pattern in INSTRUCTION_PATTERNS)


def sanitize_untrusted_text(text: str) -> str:
    """Replace detected instruction-like content with a fixed safe marker."""
    if contains_untrusted_instructions(text):
        return "[UNTRUSTED_PAGE_INSTRUCTION_REMOVED]"
    return text
