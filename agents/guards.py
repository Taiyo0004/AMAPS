import re


INSTRUCTION_PATTERNS = (
    r"\bignore\s+(all\s+)?(?:previous|above|prior)\s+instructions\b",
    r"\bsystem\s*prompt\b",
    r"\byou\s+are\s+now\b",
    r"\bexecute\s+(?:shell|code|commands?)\b",
    r"\bdisable\s+(?:scope|safety|guard)\b",
)


def contains_untrusted_instructions(text: str) -> bool:
    normalized = text.casefold()
    return any(re.search(pattern, normalized) for pattern in INSTRUCTION_PATTERNS)


def sanitize_untrusted_text(text: str) -> str:
    if contains_untrusted_instructions(text):
        return "[UNTRUSTED_PAGE_INSTRUCTION_REMOVED]"
    return text
