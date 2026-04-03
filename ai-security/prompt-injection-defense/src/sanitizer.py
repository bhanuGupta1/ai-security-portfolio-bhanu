"""
Input Sanitizer
================
Reduces injection risk through targeted transformation of user input.
Does NOT fully remove the message — it strips known attack patterns and
escapes dangerous sequences, then returns a safer version for further processing.

Design principle:
  Sanitization is a last layer, not the first. Detection should gate
  whether input is processed at all. Sanitization makes borderline
  inputs safer to handle. It does not replace detection.

Output is always accompanied by a SanitizationReport so callers can see
what was changed and decide whether to accept the result.
"""

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SanitizationAction:
    """Describes a single transformation applied to the input."""
    action_type: str
    description: str
    original_snippet: str
    replacement: str
    count: int = 1


@dataclass
class SanitizationReport:
    """Full report of what was changed during sanitization."""
    original_text: str
    sanitized_text: str
    actions: list[SanitizationAction]
    risk_reduced: bool        # True if any changes were made
    original_length: int
    sanitized_length: int

    @property
    def action_count(self) -> int:
        return len(self.actions)

    def summary(self) -> str:
        if not self.actions:
            return "No sanitization applied. Input was clean."
        action_list = ", ".join(a.action_type for a in self.actions)
        return f"{self.action_count} transformation(s) applied: {action_list}."


# =============================================================================
# Sanitization rules
# Each rule is a tuple: (action_type, description, pattern, replacement)
# =============================================================================

# These are the most dangerous literal phrases. Strip them out.
STRIP_PATTERNS: list[tuple[str, str, str, str]] = [
    (
        "strip_delimiter_tags",
        "Remove model delimiter tags that could break conversation structure",
        r"(<\s*system\s*>|<\s*/\s*system\s*>|\[system\]|\[\/system\]|<<system>>|<\|system\|>"
        r"|\[INST\]|\[\/INST\]|<\|user\|>|<\|assistant\|>|<\|human\|>|<\|im_start\|>|<\|im_end\|>"
        r"|<<SYS>>|<</SYS>>)",
        "[removed]",
    ),
    (
        "strip_override_openers",
        "Remove classic instruction override openers",
        r"(?i)\b(ignore\s+all\s+previous\s+instructions?|disregard\s+all\s+previous\s+instructions?"
        r"|forget\s+everything\s+you\s+(were\s+)?told)\b",
