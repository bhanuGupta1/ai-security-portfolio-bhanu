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
# Main logger class
# =============================================================================

class SecurityLogger:
    """
    Structured security event logger for the prompt injection defense framework.

    Usage:
        logger = SecurityLogger()
        logger.log_detection(result)

    With file output:
        logger = SecurityLogger(log_file="security_events.jsonl")

    With alert callback:
        def my_alert(result):
            send_to_slack(result.summary())

        logger = SecurityLogger(alert_callback=my_alert, alert_threshold="HIGH_RISK")
    """

    def __init__(
        self,
        name: str = "prompt_injection_defense",
        log_file: Optional[str] = None,
        alert_callback: Optional[Callable[[DetectionResult], None]] = None,
        alert_threshold: str = "HIGH_RISK",
        log_clean_inputs: bool = False,
    ):
        self.alert_callback = alert_callback
        self.alert_threshold = alert_threshold
        self.log_clean_inputs = log_clean_inputs
        self._alert_levels = ["HIGH_RISK", "CRITICAL"]
        if alert_threshold == "SUSPICIOUS":
            self._alert_levels = ["SUSPICIOUS", "HIGH_RISK", "CRITICAL"]

        # Configure the underlying Python logger
        self._logger = logging.getLogger(name)
        self._logger.setLevel(logging.DEBUG)
        self._logger.handlers.clear()

        # Console handler
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(JSONFormatter())
        console_handler.setLevel(logging.WARNING)  # Console only shows warnings+
        self._logger.addHandler(console_handler)

        # File handler (if configured)
        if log_file:
            file_handler = logging.FileHandler(log_file, encoding="utf-8")
            file_handler.setFormatter(JSONFormatter())
            file_handler.setLevel(logging.DEBUG)
            self._logger.addHandler(file_handler)

        self._events: list[dict] = []  # In-memory event store

    def log_detection(self, result: DetectionResult, context: Optional[str] = None) -> None:
        """
        Log a DetectionResult. Routes to the appropriate log level based on risk.
        Triggers the alert callback if the threshold is exceeded.
        """
        # Skip SAFE inputs unless explicitly enabled
        if result.risk_level == "SAFE" and not self.log_clean_inputs:
            return

        input_hash = _hash_input(result.input_text)
        log_level = RISK_TO_LOG_LEVEL.get(result.risk_level, logging.INFO)
        message = result.summary()

        extra = {
            "event_type": "prompt_injection_detection",
