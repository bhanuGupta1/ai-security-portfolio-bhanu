"""
Basic Attack Demo — Adversarial Attacks on Transport AI
==========================================================
Demonstrates FGSM and PGD attacks on a TransportCNN classifier.
No GPU required — runs on CPU.

Usage:
    cd ai-security/adversarial-transport-attack
    pip install torch
    python examples/basic_attack.py
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import torch
import torch.nn as nn

from src.model import TransportCNN, class_name
from src.attacks import FGSM, PGD
from src.evaluator import AttackEvaluator
from src.atlas import print_atlas_report

# ── Setup ───────────────────────────────────────────────────────
print("=" * 70)
print("  ADVERSARIAL ATTACKS ON AI IN TRANSPORT INFRASTRUCTURE")
print("  FGSM + PGD | OWASP ML01 | MITRE ATLAS AML.T0043")
print("=" * 70)

torch.manual_seed(42)

# Load model (randomly initialised — replace with trained weights)
# For production: model = load_model("transport_cnn", weights_path="model.pt")
model = TransportCNN(n_classes=43)
model.eval()

# Generate synthetic traffic sign images (replace with real GTSRB samples)
# Shape: (1, 3, 32, 32) — batch of 1, RGB, 32×32 pixels, values in [0, 1]
images = [torch.rand(1, 3, 32, 32) for _ in range(10)]
labels = []
with torch.no_grad():
    for img in images:
        logits = model(img)
        labels.append(logits.argmax(dim=1))

print(f"\n  Model: TransportCNN — 43-class GTSRB traffic sign classifier")
print(f"  Samples: {len(images)} synthetic images")

# ── 1. Single FGSM Attack ───────────────────────────────────────
print("\n\n1. SINGLE FGSM ATTACK (ε = 0.03 ≈ 8/255)\n")

fgsm = FGSM(model, epsilon=0.03)
result = fgsm.attack(images[0], labels[0])

print(f"  Original prediction : [{result.original_pred}] {class_name(result.original_pred)}")
print(f"  Original confidence : {result.original_confidence:.1%}")
print(f"  Adversarial pred    : [{result.adversarial_pred}] {class_name(result.adversarial_pred)}")
print(f"  Adversarial conf    : {result.adversarial_confidence:.1%}")
print(f"  Max pixel change    : {result.perturbation_norm:.4f}  (‖δ‖∞ ≤ ε = 0.03)")
print(f"  Attack succeeded    : {'✓ YES — prediction flipped' if result.attack_success else '✗ NO — model held'}")

# ── 2. Single PGD Attack ────────────────────────────────────────
print("\n\n2. SINGLE PGD ATTACK (ε = 0.03, 40 steps)\n")
