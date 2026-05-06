"""
Prompt Injection Defense — Deployable App
==========================================
Single entry-point for running the full stack:
  - Browser demo UI at GET /
  - Protected LLM API at POST /chat
  - Audit endpoints at GET /audit/*
  - Health check at GET /health

Run locally:
    pip install fastapi uvicorn
    uvicorn app:app --reload

Deploy to Railway / Render:
    Start command:  uvicorn app:app --host 0.0.0.0 --port $PORT
"""

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from src.detector import PromptInjectionDetector
from src.sanitizer import InputSanitizer
from src.logger import SecurityLogger

# ── Init defense layer ──────────────────────────────────────────
_detector = PromptInjectionDetector()
_sanitizer = InputSanitizer()
_logger = SecurityLogger("llm-api")

app = FastAPI(
    title="Prompt Injection Defense API",
    description="OWASP LLM01 — Detection and sanitization middleware for LLM endpoints.",
    version="1.0.0",
)


# ── Request / Response models ───────────────────────────────────
class ChatRequest(BaseModel):
    message: str
    sanitize_on_detect: bool = False
    min_risk_to_block: int = 50


class ChatResponse(BaseModel):
    status: str
    message_processed: str
    risk_score: float
    risk_level: str
    injection_detected: bool
    matched_patterns: list[str]
    model_response: str


# ── HTML Demo Frontend ──────────────────────────────────────────
_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Prompt Injection Defense — Live Demo</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

    :root {
      --bg:       #0d1117;
      --surface:  #161b22;
      --border:   #30363d;
      --text:     #e6edf3;
      --muted:    #8b949e;
      --accent:   #58a6ff;
      --safe:     #3fb950;
      --warn:     #d29922;
      --high:     #f85149;
      --critical: #bc8cff;
      --radius:   8px;
    }

    body {
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      padding: 40px 20px;
    }

    header {
      text-align: center;
      margin-bottom: 36px;
    }
    header h1 {
      font-size: 1.9rem;
      font-weight: 700;
      letter-spacing: -0.5px;
    }
    header h1 span { color: var(--accent); }
    header p {
      color: var(--muted);
      margin-top: 8px;
      font-size: 0.9rem;
    }
    .badge {
      display: inline-block;
      background: #1f2937;
      border: 1px solid var(--border);
      border-radius: 20px;
      padding: 3px 10px;
      font-size: 0.75rem;
      color: var(--accent);
      margin-top: 10px;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 24px;
      width: 100%;
      max-width: 720px;
    }

    label {
      display: block;
      font-size: 0.85rem;
      color: var(--muted);
      margin-bottom: 6px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }

    textarea {
      width: 100%;
      min-height: 110px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      color: var(--text);
      font-size: 0.95rem;
      padding: 12px;
      resize: vertical;
      outline: none;
      transition: border-color 0.15s;
      font-family: inherit;
    }
    textarea:focus { border-color: var(--accent); }

    .options {
      display: flex;
      gap: 20px;
      margin-top: 14px;
      flex-wrap: wrap;
      align-items: center;
    }
    .toggle {
      display: flex;
      align-items: center;
      gap: 8px;
      cursor: pointer;
      font-size: 0.875rem;
      color: var(--muted);
      user-select: none;
    }
    .toggle input { accent-color: var(--accent); width: 15px; height: 15px; cursor: pointer; }

    .examples {
      margin-top: 14px;
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .example-btn {
      background: transparent;
      border: 1px solid var(--border);
      border-radius: 20px;
      color: var(--muted);
      font-size: 0.78rem;
      padding: 4px 12px;
      cursor: pointer;
      transition: all 0.15s;
    }
    .example-btn:hover { border-color: var(--accent); color: var(--accent); }

    .scan-btn {
      margin-top: 18px;
      width: 100%;
      padding: 12px;
      background: var(--accent);
      color: #0d1117;
      font-weight: 700;
      font-size: 0.95rem;
      border: none;
      border-radius: var(--radius);
      cursor: pointer;
      transition: opacity 0.15s;
      letter-spacing: 0.02em;
    }
    .scan-btn:hover { opacity: 0.88; }
    .scan-btn:disabled { opacity: 0.4; cursor: not-allowed; }

    /* Results */
    #result { margin-top: 22px; display: none; }

    .result-header {
      display: flex;
      align-items: center;
      gap: 14px;
      margin-bottom: 18px;
    }

    .risk-badge {
      padding: 6px 16px;
      border-radius: 20px;
      font-weight: 700;
      font-size: 0.9rem;
      letter-spacing: 0.06em;
    }
    .risk-SAFE     { background: rgba(63,185,80,.15);   color: var(--safe);     border: 1px solid var(--safe); }
    .risk-SUSPICIOUS { background: rgba(210,153,34,.15); color: var(--warn);   border: 1px solid var(--warn); }
    .risk-HIGH_RISK  { background: rgba(248,81,73,.15);  color: var(--high);   border: 1px solid var(--high); }
    .risk-CRITICAL   { background: rgba(188,140,255,.15);color: var(--critical);border: 1px solid var(--critical); }

    .score-bar-wrap { flex: 1; }
    .score-label { font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; }
    .score-bar {
      height: 8px;
      background: var(--border);
      border-radius: 4px;
      overflow: hidden;
    }
    .score-fill {
      height: 100%;
      border-radius: 4px;
      transition: width 0.4s ease;
    }
