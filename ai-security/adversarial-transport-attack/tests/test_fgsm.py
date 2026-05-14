"""
Tests for FGSM attack.
All tests use TinyCNN (CPU, no downloads, no GPU required).
"""

import pytest
import torch

from src.attacks.fgsm import FGSM
from src.attacks.base import AttackResult


class TestFGSMOutput:
    """AttackResult structure and type correctness."""

    def test_returns_attack_result(self, tiny_model, sample_image, sample_label):
        fgsm = FGSM(tiny_model, epsilon=0.1)
        result = fgsm.attack(sample_image, sample_label)
        assert isinstance(result, AttackResult)

    def test_attack_name(self, tiny_model, sample_image, sample_label):
        fgsm = FGSM(tiny_model, epsilon=0.1)
        result = fgsm.attack(sample_image, sample_label)
        assert result.attack_name == "FGSM"

    def test_n_iterations_is_one(self, tiny_model, sample_image, sample_label):
        fgsm = FGSM(tiny_model, epsilon=0.1)
        result = fgsm.attack(sample_image, sample_label)
        assert result.n_iterations == 1

    def test_epsilon_recorded(self, tiny_model, sample_image, sample_label):
        fgsm = FGSM(tiny_model, epsilon=0.05)
        result = fgsm.attack(sample_image, sample_label)
        assert result.epsilon == pytest.approx(0.05)


class TestFGSMPerturbation:
    """Perturbation bounds and image validity."""

    def test_adversarial_differs_from_original(self, tiny_model, sample_image, sample_label):
        fgsm = FGSM(tiny_model, epsilon=0.1)
        result = fgsm.attack(sample_image, sample_label)
        # Adversarial image must differ from original
        assert not torch.allclose(result.original, result.adversarial)

    def test_perturbation_within_epsilon(self, tiny_model, sample_image, sample_label):
        epsilon = 0.05
        fgsm = FGSM(tiny_model, epsilon=epsilon)
        result = fgsm.attack(sample_image, sample_label)
        max_diff = (result.adversarial - result.original).abs().max().item()
        assert max_diff <= epsilon + 1e-6, (
            f"Max perturbation {max_diff:.6f} exceeds epsilon {epsilon}"
        )

    def test_adversarial_in_valid_range(self, tiny_model, sample_image, sample_label):
        fgsm = FGSM(tiny_model, epsilon=0.3)
        result = fgsm.attack(sample_image, sample_label)
        assert result.adversarial.min() >= -1e-6
