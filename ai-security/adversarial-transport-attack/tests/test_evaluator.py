"""
Tests for AttackEvaluator.
"""

import pytest
import json

from src.evaluator import AttackEvaluator, EpsilonResult


class TestEvaluatorBasic:

    def test_evaluate_returns_dict(self, tiny_model, batch_images, batch_labels):
        evaluator = AttackEvaluator(tiny_model, epsilons=[0.1, 0.3])
        report = evaluator.evaluate(batch_images, batch_labels, attacks=["FGSM"])
        assert isinstance(report, dict)
        assert "FGSM" in report

    def test_evaluate_fgsm_and_pgd(self, tiny_model, batch_images, batch_labels):
        evaluator = AttackEvaluator(tiny_model, epsilons=[0.1], pgd_steps=3)
        report = evaluator.evaluate(batch_images, batch_labels, attacks=["FGSM", "PGD"])
        assert "FGSM" in report
        assert "PGD" in report

    def test_epsilon_results_count(self, tiny_model, batch_images, batch_labels):
        epsilons = [0.01, 0.05, 0.1]
        evaluator = AttackEvaluator(tiny_model, epsilons=epsilons)
        report = evaluator.evaluate(batch_images, batch_labels, attacks=["FGSM"])
        assert len(report["FGSM"]) == len(epsilons)

    def test_epsilon_result_type(self, tiny_model, batch_images, batch_labels):
        evaluator = AttackEvaluator(tiny_model, epsilons=[0.1])
        report = evaluator.evaluate(batch_images, batch_labels, attacks=["FGSM"])
        assert isinstance(report["FGSM"][0], EpsilonResult)


class TestEpsilonResult:

    def test_n_samples_matches_input(self, tiny_model, batch_images, batch_labels):
        evaluator = AttackEvaluator(tiny_model, epsilons=[0.1])
        report = evaluator.evaluate(batch_images, batch_labels, attacks=["FGSM"])
        result = report["FGSM"][0]
        assert result.n_samples == len(batch_images)

    def test_success_rate_in_range(self, tiny_model, batch_images, batch_labels):
        evaluator = AttackEvaluator(tiny_model, epsilons=[0.1])
        report = evaluator.evaluate(batch_images, batch_labels, attacks=["FGSM"])
        result = report["FGSM"][0]
        assert 0.0 <= result.success_rate <= 1.0

    def test_n_successful_consistent(self, tiny_model, batch_images, batch_labels):
        evaluator = AttackEvaluator(tiny_model, epsilons=[0.1])
        report = evaluator.evaluate(batch_images, batch_labels, attacks=["FGSM"])
