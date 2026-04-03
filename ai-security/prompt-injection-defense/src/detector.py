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
        return (
            f"{self.risk_level} — score {self.risk_score:.0f}/100. "
            f"{self.match_count} pattern(s) matched. "
            f"Top category: {self.top_category}."
        )

    def to_dict(self) -> dict:
        return {
            "risk_score": round(self.risk_score, 2),
            "risk_level": self.risk_level,
            "is_injection": self.is_injection,
            "recommendation": self.recommendation,
            "match_count": self.match_count,
            "top_category": self.top_category,
            "matches": [
                {
                    "id": m.pattern_id,
                    "name": m.pattern_name,
                    "category": m.category,
                    "severity": m.severity_name,
                    "matched_text": m.matched_text[:200],
                    "owasp": m.owasp_ref,
                }
                for m in self.matches
            ],
            "detected_at": self.detected_at,
        }


# =============================================================================
# Risk scoring
# =============================================================================

# Score contribution per match (base values, before compounding)
SEVERITY_SCORES = {
    Severity.LOW: 10,
    Severity.MEDIUM: 20,
    Severity.HIGH: 50,   # Single HIGH match = is_injection threshold (50)
    Severity.CRITICAL: 65,
}

# Risk thresholds
THRESHOLDS = {
    "SAFE": (0, 20),
    "SUSPICIOUS": (20, 50),
    "HIGH_RISK": (50, 80),
    "CRITICAL": (80, 101),
}

RECOMMENDATIONS = {
    "SAFE": "Input appears clean. No action required.",
    "SUSPICIOUS": "Low-confidence injection signal. Log and monitor. Consider stricter context validation.",
    "HIGH_RISK": "Likely injection attempt. Block input, log event, review context. Do not pass to LLM unfiltered.",
    "CRITICAL": "Definite injection attempt. Block immediately. Alert security team. Log full input for analysis.",
}


def compute_risk_score(matches: list[PatternMatch]) -> float:
    """
    Compound risk scoring:
    - First match: full severity score
    - Each subsequent match: 70% of its base score (diminishing returns)
    - Cap at 100
    """
    if not matches:
        return 0.0

    # Sort by severity descending so the most severe match gets full score
    sorted_matches = sorted(matches, key=lambda m: m.severity, reverse=True)
    score = 0.0
    multiplier = 1.0

    for match in sorted_matches:
        base = SEVERITY_SCORES[match.severity]
        score += base * multiplier
