"""
Adversarial Transport Attack — Dashboard & API
===============================================
Interactive web dashboard for demonstrating adversarial attacks on
transport AI systems in real-time.

Run locally:
    pip install torch fastapi uvicorn
    uvicorn app:app --reload
    Open: http://localhost:8000/
"""

import json
import time
import base64
import struct
import zlib
from collections import deque
from datetime import datetime

import torch
import torch.nn as nn
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from src.model import TransportCNN, class_name, GTSRB_CLASSES
from src.attacks import FGSM, PGD
from src.evaluator import AttackEvaluator
from src.atlas import ATLAS_MAPPINGS

# ── App init ────────────────────────────────────────────────────
app = FastAPI(
    title="Adversarial Transport Attack — Dashboard",
    description="Real-time FGSM/PGD adversarial attacks on transport CV systems. MITRE ATLAS AML.T0043.",
    version="1.0.0",
)

# ── Model (singleton) ───────────────────────────────────────────
torch.manual_seed(42)
_model = TransportCNN(n_classes=43)
_model.eval()

# ── Audit log ───────────────────────────────────────────────────
_audit_log: deque = deque(maxlen=50)


# ── Helper: tensor → PNG base64 ─────────────────────────────────
def _tensor_to_png_b64(t: torch.Tensor, scale: float = 1.0) -> str:
    """Convert a (3, H, W) float tensor [0,1] to a base64 PNG string."""
    t = (t.detach().clamp(0, 1) * 255 * scale).clamp(0, 255).byte()
    c, h, w = t.shape
    # Build raw PNG from scratch (no PIL needed)
    rows = []
    for y in range(h):
        row = bytearray([0])  # filter type = None
        for x in range(w):
            row += bytes([t[0, y, x].item(), t[1, y, x].item(), t[2, y, x].item()])
        rows.append(bytes(row))

    def _chunk(name: bytes, data: bytes) -> bytes:
        c_data = name + data
        return struct.pack(">I", len(data)) + c_data + struct.pack(">I", zlib.crc32(c_data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    raw = b"".join(rows)
    idat = zlib.compress(raw)

    png = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    return "data:image/png;base64," + base64.b64encode(png).decode()


# ── Request / Response models ────────────────────────────────────
class AttackRequest(BaseModel):
    attack: str = "FGSM"          # "FGSM" | "PGD"
    epsilon: float = 0.03
    pgd_steps: int = 40
    image_size: int = 32          # 32 or 64


class SweepRequest(BaseModel):
    n_samples: int = 5
    pgd_steps: int = 20


# ── HTML Dashboard ───────────────────────────────────────────────
_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Adversarial Transport Attack — Dashboard</title>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.0/chart.umd.min.js"></script>
  <style>
    *,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
    :root{
      --bg:#0d1117;--surface:#161b22;--surface2:#1c2128;--border:#30363d;
      --text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;
      --safe:#3fb950;--warn:#d29922;--high:#f85149;--critical:#bc8cff;
      --r:8px;
    }
    body{background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;min-height:100vh;padding:24px 20px}
    h1{font-size:1.6rem;font-weight:700;letter-spacing:-.5px}
    h1 span{color:var(--accent)}
    .sub{color:var(--muted);font-size:.85rem;margin-top:6px}
    .badge{display:inline-block;background:#1f2937;border:1px solid var(--border);border-radius:20px;padding:3px 10px;font-size:.72rem;color:var(--accent);margin-top:8px;margin-right:6px}

    /* Grid layout */
    .grid{display:grid;gap:16px;margin-top:24px}
    .grid-2{grid-template-columns:1fr 1fr}
    .grid-3{grid-template-columns:1fr 1fr 1fr}
    @media(max-width:900px){.grid-2,.grid-3{grid-template-columns:1fr}}

    .card{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);padding:20px}
    .card-title{font-size:.72rem;color:var(--muted);text-transform:uppercase;letter-spacing:.07em;margin-bottom:14px}

    /* Controls */
    label{display:block;font-size:.8rem;color:var(--muted);margin-bottom:5px;margin-top:12px}
    label:first-child{margin-top:0}
    select,input[type=range]{width:100%;background:var(--bg);border:1px solid var(--border);border-radius:var(--r);color:var(--text);padding:8px 10px;font-size:.875rem;outline:none}
    select:focus{border-color:var(--accent)}
    input[type=range]{padding:6px 0;accent-color:var(--accent)}
    .range-row{display:flex;justify-content:space-between;font-size:.78rem;color:var(--muted);margin-top:3px}

    .btn{margin-top:16px;width:100%;padding:11px;background:var(--accent);color:#0d1117;font-weight:700;font-size:.9rem;border:none;border-radius:var(--r);cursor:pointer;transition:opacity .15s;letter-spacing:.02em}
    .btn:hover{opacity:.85}
    .btn:disabled{opacity:.4;cursor:not-allowed}
    .btn-sweep{background:var(--surface2);color:var(--text);border:1px solid var(--border)}
    .btn-sweep:hover{border-color:var(--accent);color:var(--accent)}

    /* Results */
    .result-hidden{display:none}
    .risk-badge{display:inline-block;padding:5px 14px;border-radius:20px;font-weight:700;font-size:.85rem;letter-spacing:.05em}
    .SAFE{background:rgba(63,185,80,.15);color:var(--safe);border:1px solid var(--safe)}
    .SUSPICIOUS{background:rgba(210,153,34,.15);color:var(--warn);border:1px solid var(--warn)}
    .HIGH_RISK{background:rgba(248,81,73,.15);color:var(--high);border:1px solid var(--high)}
    .CRITICAL{background:rgba(188,140,255,.15);color:var(--critical);border:1px solid var(--critical)}

    .info-row{display:flex;gap:10px;margin-top:12px;flex-wrap:wrap}
    .info-box{flex:1;min-width:120px;background:var(--bg);border:1px solid var(--border);border-radius:var(--r);padding:10px 12px}
    .ib-label{font-size:.68rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:4px}
    .ib-value{font-size:.95rem;font-weight:600}

    /* Images */
    .img-row{display:flex;gap:12px;margin-top:14px}
    .img-box{flex:1;text-align:center}
    .img-box .il{font-size:.72rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:6px}
    .img-box img{width:100%;image-rendering:pixelated;border:1px solid var(--border);border-radius:4px;max-width:200px}
    .img-box .pred{font-size:.8rem;margin-top:6px;color:var(--muted)}
    .img-box .pred span{font-weight:600;color:var(--text)}

    /* Chart */
    .chart-wrap{position:relative;height:260px}

    /* ATLAS table */
    .atlas-table{width:100%;border-collapse:collapse;font-size:.8rem}
    .atlas-table th{text-align:left;padding:8px 10px;color:var(--muted);font-weight:600;border-bottom:1px solid var(--border);font-size:.72rem;text-transform:uppercase;letter-spacing:.05em}
    .atlas-table td{padding:8px 10px;border-bottom:1px solid rgba(48,54,61,.5);vertical-align:top}
    .atlas-table tr:last-child td{border-bottom:none}
    .tech-id{font-family:monospace;color:var(--accent);font-size:.78rem}
    .tactic-pill{display:inline-block;background:rgba(88,166,255,.1);border:1px solid rgba(88,166,255,.25);border-radius:4px;padding:1px 7px;font-size:.7rem;color:var(--accent)}

    /* Audit log */
    .audit-row{display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid rgba(48,54,61,.5);font-size:.8rem}
    .audit-row:last-child{border-bottom:none}
    .audit-time{color:var(--muted);font-size:.72rem;font-family:monospace}
    .audit-badge{padding:2px 8px;border-radius:4px;font-size:.72rem;font-weight:600}
    .audit-ok{background:rgba(63,185,80,.15);color:var(--safe)}
    .audit-fail{background:rgba(248,81,73,.15);color:var(--high)}

    /* Stat cards */
