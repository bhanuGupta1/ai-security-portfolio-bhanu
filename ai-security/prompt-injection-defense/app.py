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
