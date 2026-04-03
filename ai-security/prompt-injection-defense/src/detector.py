"""
Prompt Injection Detector
==========================
Rule-based detection engine with multi-pattern matching and risk scoring.

Detection pipeline:
  1. Normalize input (unicode, whitespace, case)
  2. Match all patterns in the catalog
  3. Score matches by severity and coverage
  4. Return DetectionResult with matched patterns, risk score, and recommendation

Risk scoring:
  - Each matched pattern contributes its severity score
  - Multiple matches compound (diminishing returns to avoid score inflation)
  - Final score: 0-100 (0 = clean, 100 = definitely malicious)
  - Thresholds: SAFE <20, SUSPICIOUS 20-49, HIGH_RISK 50-79, CRITICAL 80+
"""

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from .patterns import PatternCatalog, Pattern, Severity


# =============================================================================
# Data structures
# =============================================================================

@dataclass
class PatternMatch:
    """A single pattern that matched in the input."""
    pattern_id: str
    pattern_name: str
    category: str
    severity: Severity
    severity_name: str
    matched_text: str
    start: int
    end: int
    owasp_ref: str


@dataclass
class DetectionResult:
    """
    Full result of running the detector on a single input.
    This is the primary output of the detection engine.
    """
    input_text: str
    input_length: int
    normalized_text: str
    matches: list[PatternMatch]
    risk_score: float          # 0-100
    risk_level: str            # SAFE / SUSPICIOUS / HIGH_RISK / CRITICAL
    is_injection: bool         # True if risk_score >= 50
    recommendation: str
    top_category: Optional[str]
    detected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def match_count(self) -> int:
        return len(self.matches)

    @property
    def highest_severity(self) -> Optional[Severity]:
        if not self.matches:
            return None
        return max(m.severity for m in self.matches)

    def summary(self) -> str:
        if not self.is_injection:
            return f"CLEAN — score {self.risk_score:.0f}/100. No injection detected."
