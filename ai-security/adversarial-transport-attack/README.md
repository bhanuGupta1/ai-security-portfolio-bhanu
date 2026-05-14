# Adversarial Attacks on AI in Transport Infrastructure

> FGSM and PGD adversarial attack framework for transport CV systems — MITRE ATLAS | OWASP ML01

[![Tests](https://github.com/bhanuguptagarg/ai-security-portfolio-bhanu/actions/workflows/adversarial-tests.yml/badge.svg)](https://github.com/bhanuguptagarg/ai-security-portfolio-bhanu/actions/workflows/adversarial-tests.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)
![PyTorch](https://img.shields.io/badge/PyTorch-2.0%2B-red)
![MITRE ATLAS](https://img.shields.io/badge/MITRE-ATLAS%20AML.T0043-orange)

---

## What This Is

Autonomous vehicle perception systems, traffic sign recognition models, and pedestrian detection networks are AI systems embedded in critical transport infrastructure. This project demonstrates that these models are vulnerable to **adversarial attacks** — imperceptible pixel-level perturbations that cause reliable misclassification while appearing completely normal to human observers.

**Core finding:** A STOP sign with a carefully computed adversarial sticker — invisible to any human driver — can be misclassified as a SPEED LIMIT sign by an AV perception system. At ε = 0.03 (≈8 pixel values out of 255), the perturbation is completely imperceptible.

This is not theoretical. Adversarial examples against traffic sign classifiers have been demonstrated in production by researchers at CMU, UC Berkeley, and MIT.

---

## Attacks Implemented

### FGSM — Fast Gradient Sign Method
*(Goodfellow et al., 2014 — [arxiv:1412.6572](https://arxiv.org/abs/1412.6572))*

Single-step white-box attack. Computes the gradient of the loss with respect to the input, then perturbs in the direction that maximises the loss — bounded by ε in L-inf norm.

```
x_adv = x + ε · sign(∇_x J(θ, x, y))
```

Fast and cheap. Used to rapidly evaluate model vulnerability at scale.

### PGD — Projected Gradient Descent
*(Madry et al., 2017 — [arxiv:1706.06083](https://arxiv.org/abs/1706.06083))*

Iterative extension of FGSM. Takes multiple small steps, each projected back onto the L-inf epsilon-ball. With random initialisation, PGD is the standard benchmark for adversarial robustness — if a model survives PGD, it survives most known attacks.

```
x^(t+1) = Π_{B(x,ε)} [ x^(t) + α · sign(∇_x J(θ, x^(t), y)) ]
```

Consistently achieves higher success rates than FGSM at all epsilon values.

---

## Quick Start

```bash
pip install torch
# Optional: pip install torchvision  (for pretrained ResNet-18)

cd ai-security/adversarial-transport-attack
python examples/basic_attack.py
```

### Library usage

```python
import torch
from src.model import TransportCNN, class_name
from src.attacks import FGSM, PGD
from src.evaluator import AttackEvaluator

# Load model
model = TransportCNN(n_classes=43)   # 43-class GTSRB classifier
model.eval()

# Single FGSM attack
fgsm = FGSM(model, epsilon=0.03)
x = torch.rand(1, 3, 32, 32)        # Replace with real traffic sign image
y = torch.tensor([14])               # Class 14 = STOP sign

result = fgsm.attack(x, y)
print(result.original_pred)          # 14  (STOP)
print(result.adversarial_pred)       # e.g. 1  (Speed limit 30km/h)
