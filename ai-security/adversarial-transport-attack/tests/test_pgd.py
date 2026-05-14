"""
Tests for PGD attack.
All tests use TinyCNN (CPU, no downloads, no GPU required).
"""

import pytest
import torch

from src.attacks.pgd import PGD
from src.attacks.base import AttackResult


class TestPGDOutput:
    """AttackResult structure and type correctness."""

    def test_returns_attack_result(self, tiny_model, sample_image, sample_label):
        pgd = PGD(tiny_model, epsilon=0.1, n_steps=5)
        result = pgd.attack(sample_image, sample_label)
        assert isinstance(result, AttackResult)

    def test_attack_name_includes_steps(self, tiny_model, sample_image, sample_label):
        pgd = PGD(tiny_model, epsilon=0.1, n_steps=10)
        result = pgd.attack(sample_image, sample_label)
        assert "PGD" in result.attack_name
        assert "10" in result.attack_name

    def test_n_iterations_recorded(self, tiny_model, sample_image, sample_label):
        pgd = PGD(tiny_model, epsilon=0.1, n_steps=7)
        result = pgd.attack(sample_image, sample_label)
        assert result.n_iterations == 7

    def test_epsilon_recorded(self, tiny_model, sample_image, sample_label):
        pgd = PGD(tiny_model, epsilon=0.04, n_steps=5)
        result = pgd.attack(sample_image, sample_label)
        assert result.epsilon == pytest.approx(0.04)


class TestPGDPerturbation:
    """Perturbation bounds — PGD must respect L-inf epsilon-ball."""

    def test_adversarial_differs_from_original(self, tiny_model, sample_image, sample_label):
        pgd = PGD(tiny_model, epsilon=0.1, n_steps=5)
        result = pgd.attack(sample_image, sample_label)
        assert not torch.allclose(result.original, result.adversarial)

    def test_perturbation_within_epsilon(self, tiny_model, sample_image, sample_label):
        epsilon = 0.05
        pgd = PGD(tiny_model, epsilon=epsilon, n_steps=10)
        result = pgd.attack(sample_image, sample_label)
        max_diff = (result.adversarial - result.original).abs().max().item()
        assert max_diff <= epsilon + 1e-5, (
            f"PGD violated L-inf bound: {max_diff:.6f} > {epsilon}"
        )

    def test_adversarial_in_valid_range(self, tiny_model, sample_image, sample_label):
        pgd = PGD(tiny_model, epsilon=0.3, n_steps=5)
