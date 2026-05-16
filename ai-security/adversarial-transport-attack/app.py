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


