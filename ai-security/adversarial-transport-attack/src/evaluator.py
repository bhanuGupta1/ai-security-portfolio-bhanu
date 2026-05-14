"""
Attack Evaluator
=================
Runs FGSM and PGD attacks across a range of epsilon values and
produces structured evaluation results — attack success rate, average
confidence drop, and perturbation norms.

Used to generate the risk assessment tables in the README and report.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import torch
import torch.nn as nn

from .attacks.fgsm import FGSM
from .attacks.pgd import PGD
from .attacks.base import AttackResult

if TYPE_CHECKING:
    pass


@dataclass
class EpsilonResult:
    """Aggregate results for attacks at a single epsilon value."""
    epsilon: float
    attack_name: str
    n_samples: int
    n_successful: int
    success_rate: float
    avg_confidence_drop: float
    avg_perturbation_norm: float
    results: list[AttackResult] = field(default_factory=list, repr=False)

    def to_dict(self) -> dict:
        return {
            "epsilon": self.epsilon,
            "attack": self.attack_name,
            "n_samples": self.n_samples,
            "n_successful": self.n_successful,
            "success_rate": round(self.success_rate, 4),
            "avg_confidence_drop": round(self.avg_confidence_drop, 4),
            "avg_perturbation_norm": round(self.avg_perturbation_norm, 6),
        }


class AttackEvaluator:
    """
    Evaluates adversarial attacks across epsilon values and attack types.

    Usage:
        evaluator = AttackEvaluator(model)
        report = evaluator.evaluate(images, labels)
        evaluator.print_report(report)
    """

    DEFAULT_EPSILONS = [0.01, 0.02, 0.03, 0.05, 0.1, 0.2, 0.3]
