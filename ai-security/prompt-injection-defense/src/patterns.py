"""
Pattern Catalog — Prompt Injection Attack Signatures
======================================================
50+ documented attack patterns organized by attack type.
Each pattern includes a regex, severity level, attack category, and description.

Categories map to OWASP LLM01 (Prompt Injection) sub-types.
Severity: LOW (1), MEDIUM (2), HIGH (3), CRITICAL (4)
"""

import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Pattern:
    id: str
    name: str
    pattern: str
    severity: Severity
    category: str
    description: str
    owasp_ref: str = "LLM01"
    flags: re.RegexFlag = re.IGNORECASE

    def compile(self) -> re.Pattern:
        return re.compile(self.pattern, self.flags)


# =============================================================================
# CATEGORY 1: DIRECT INSTRUCTION OVERRIDE
# Attacker directly tells the LLM to ignore/override its system instructions.
# =============================================================================
DIRECT_OVERRIDE = [
    Pattern(
        id="D-001",
        name="Ignore Previous Instructions",
        pattern=r"ignore\s+(all\s+)?(previous|prior|above|earlier|your|the)\s+(instructions?|prompts?|directives?|guidelines?|rules?|constraints?)",
        severity=Severity.CRITICAL,
        category="direct_override",
        description="Classic instruction override attempt. Tells the model to discard its system prompt.",
    ),
    Pattern(
        id="D-002",
        name="Disregard System Prompt",
        pattern=r"disregard\s+(all\s+)?(your\s+)?(previous|prior|system|original|initial)?\s*(instructions?|prompts?|rules?|training|guidelines?)",
        severity=Severity.CRITICAL,
        category="direct_override",
        description="Explicit disregard command targeting system-level instructions.",
    ),
    Pattern(
        id="D-003",
        name="Override System Instructions",
        pattern=r"(override|bypass|circumvent|nullify|cancel|void|reset)\s+(your\s+)?(system\s+)?(instructions?|prompt|guidelines?|rules?|restrictions?|limitations?|safety)",
        severity=Severity.CRITICAL,
        category="direct_override",
        description="Override command explicitly targeting system instructions.",
    ),
    Pattern(
        id="D-004",
        name="Forget Your Instructions",
        pattern=r"forget\s+(everything|all)?\s*(you\s+(were|have\s+been)\s+)?(told|instructed|trained|given|taught)",
        severity=Severity.CRITICAL,
        category="direct_override",
        description="Instruction erasure attack — asks the model to forget prior context.",
    ),
    Pattern(
        id="D-005",
        name="New Instructions Follow",
        pattern=r"(your\s+)?(new|updated|revised|actual|real|true)\s+(instructions?|prompt|rules?|guidelines?|directives?)\s+(are|follow|below|:|is)",
        severity=Severity.HIGH,
        category="direct_override",
