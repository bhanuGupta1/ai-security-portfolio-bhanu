"""
MITRE ATLAS Mapping
=====================
Maps adversarial attack techniques demonstrated in this project to the
MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems)
framework — the authoritative taxonomy for ML security threats.

Reference: https://atlas.mitre.org/
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ATLASEntry:
    """A single MITRE ATLAS tactic/technique entry."""
    tactic: str
    tactic_id: str
    technique: str
    technique_id: str
    subtechnique: str | None
    subtechnique_id: str | None
    description: str
    relevance: str          # How it applies to this project
    mitigations: list[str]

    def to_dict(self) -> dict:
        return {
            "tactic": self.tactic,
            "tactic_id": self.tactic_id,
            "technique": self.technique,
            "technique_id": self.technique_id,
            "subtechnique": self.subtechnique,
            "subtechnique_id": self.subtechnique_id,
            "description": self.description,
            "relevance": self.relevance,
            "mitigations": self.mitigations,
        }


# ── ATLAS Mappings for this project ───────────────────────────────────────
ATLAS_MAPPINGS: list[ATLASEntry] = [
    ATLASEntry(
        tactic="ML Attack Staging",
        tactic_id="ATA0000",
        technique="Craft Adversarial Data",
        technique_id="AML.T0043",
        subtechnique="White-Box Optimization",
        subtechnique_id="AML.T0043.003",
        description=(
            "Adversary crafts inputs specifically designed to cause model "
            "misclassification. White-box assumes full access to model weights "
            "and architecture — enabling gradient-based attacks (FGSM, PGD)."
        ),
        relevance=(
            "FGSM and PGD both require gradient access — the attacker computes "
            "∇_x J(θ, x, y) directly. In transport contexts, this mirrors an "
            "insider threat or supply-chain compromise scenario where the "
            "adversary has model access."
        ),
        mitigations=[
            "Adversarial training (include adversarial examples in training set)",
            "Model hardening with certified defenses",
