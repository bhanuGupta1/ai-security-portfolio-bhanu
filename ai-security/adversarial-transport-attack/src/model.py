"""
Transport CV Model — Loader and Wrapper
========================================
Provides a standard interface for loading image classifiers used in
transport/infrastructure CV systems.

Supports:
  - TransportCNN: lightweight CNN trained on GTSRB (German Traffic Sign
    Recognition Benchmark) — 43 traffic sign classes
  - Pretrained ResNet-18 from torchvision (ImageNet — for proof-of-concept
    attacks against a production-grade architecture)

GTSRB class reference (selected):
    0  = Speed limit (20km/h)
    1  = Speed limit (30km/h)
    14 = Stop
    17 = No entry
    33 = Turn right ahead
    38 = Keep right
"""

from __future__ import annotations

import torch
import torch.nn as nn


# ── Lightweight CNN for GTSRB / traffic sign classification ────────────────
class TransportCNN(nn.Module):
    """
    Compact convolutional network for traffic sign classification.

    Architecture:
        Conv(3→32, 3×3) → BN → ReLU → MaxPool
        Conv(32→64, 3×3) → BN → ReLU → MaxPool
        Conv(64→128, 3×3) → BN → ReLU → AdaptiveAvgPool(4×4)
        FC(128*16 → 256) → ReLU → Dropout(0.4)
        FC(256 → n_classes)

    Input:  (B, 3, H, W)  — H, W ≥ 32, values in [0, 1]
    Output: (B, n_classes) logits
    """

    def __init__(self, n_classes: int = 43):
        super().__init__()
        self.features = nn.Sequential(
            # Block 1
            nn.Conv2d(3, 32, kernel_size=3, padding=1),
            nn.BatchNorm2d(32),
            nn.ReLU(inplace=True),
            nn.MaxPool2d(2, 2),
            # Block 2
            nn.Conv2d(32, 64, kernel_size=3, padding=1),
            nn.BatchNorm2d(64),
            nn.ReLU(inplace=True),
            nn.MaxPool2d(2, 2),
            # Block 3
            nn.Conv2d(64, 128, kernel_size=3, padding=1),
            nn.BatchNorm2d(128),
            nn.ReLU(inplace=True),
            nn.AdaptiveAvgPool2d((4, 4)),
        )
        self.classifier = nn.Sequential(
            nn.Flatten(),
            nn.Linear(128 * 4 * 4, 256),
            nn.ReLU(inplace=True),
            nn.Dropout(0.4),
            nn.Linear(256, n_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.classifier(self.features(x))


# ── Model factory ──────────────────────────────────────────────────────────
def load_model(
    architecture: str = "transport_cnn",
    n_classes: int = 43,
    pretrained: bool = False,
    weights_path: str | None = None,
    device: str = "cpu",
) -> nn.Module:
    """
    Load a transport CV model.

    Args:
        architecture: "transport_cnn" | "resnet18"
        n_classes:    Number of output classes (43 for GTSRB)
        pretrained:   If True and architecture="resnet18", load ImageNet weights
