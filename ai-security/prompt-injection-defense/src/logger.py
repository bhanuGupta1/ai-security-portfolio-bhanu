"""
Security Event Logger
======================
Structured logging for prompt injection detection events.
Outputs JSON-structured logs for SIEM integration or file analysis.
Supports alert thresholds for high-severity events.

Log levels:
  - INFO: Clean inputs (optional, disabled by default to reduce noise)
  - WARNING: SUSPICIOUS inputs (score 20-49)
  - ERROR: HIGH_RISK inputs (score 50-79)
  - CRITICAL: CRITICAL inputs (score 80+)

Alert channels:
  - Console (always on)
  - File (if log_file path is configured)
  - Custom alert callback (for integration with Slack, PagerDuty, etc.)
"""

import hashlib
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from .detector import DetectionResult


# =============================================================================
# JSON formatter for structured logging
# =============================================================================

class JSONFormatter(logging.Formatter):
    """Formats log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        # Attach extra fields if present
        for key in ("event_type", "risk_level", "risk_score", "input_hash", "match_count", "top_category"):
            if hasattr(record, key):
                log_entry[key] = getattr(record, key)
        return json.dumps(log_entry)


# =============================================================================
# Alert threshold configuration
# =============================================================================

# Map risk levels to Python log levels
RISK_TO_LOG_LEVEL = {
    "SAFE": logging.INFO,
    "SUSPICIOUS": logging.WARNING,
    "HIGH_RISK": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}


def _hash_input(text: str) -> str:
    """SHA-256 hash of the input for safe logging (never log raw user input to files)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


# =============================================================================
