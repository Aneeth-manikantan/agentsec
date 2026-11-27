"""Model routing by task type and uncertainty (fintech-mvp-definition.md §8).

Never route by guessed severity: severity is an output of the analysis, and attack paths are chains of
individually low-severity findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Task(StrEnum):
    PARSE = "parse"  # parsing code/advisories, summarising, version matching, formatting
    REVIEW_CODE = "review_code"  # reading code for weak spots
    SKEPTIC = "skeptic"  # challenging an attack path
    FIX = "fix"  # writing a fix
    MAP_COMPLIANCE = "map_compliance"  # drafting a compliance mapping
    CHAIN_ATTACK = "chain_attack"  # multi-step attack paths across files
    RESOLVE = "resolve"  # settling a disagreement between two runs


@dataclass(frozen=True)
class ModelChoice:
    tier: int
    model: str
    effort: str


# Tier 0 is "no model": scanners and lookups, handled outside the router.
TIERS: dict[int, ModelChoice] = {
    1: ModelChoice(1, "claude-haiku-5-5", "low"),
    2: ModelChoice(2, "claude-sonnet-5-5", "medium"),
    3: ModelChoice(3, "claude-fable-5-2", "high"),
}

BASE_TIER: dict[Task, int] = {
    Task.PARSE: 1,
    Task.REVIEW_CODE: 2,
    Task.SKEPTIC: 2,
    Task.FIX: 2,
    Task.MAP_COMPLIANCE: 2,
    Task.CHAIN_ATTACK: 3,
    Task.RESOLVE: 3,
}

# Anything touching these starts at tier 2 or higher.
SENSITIVE = {"identity", "iam", "permissions", "network", "data", "storage", "secrets"}

# Prices per million tokens (input, output), Anthropic API, November 2026.
PRICES = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-opus-5-5": (4.00, 20.00),
    "claude-fable-5-2": (8.00, 40.00),
}

CONFIDENCE_FLOOR = 0.6  # below this, the result is re-run one tier up


def single_model_tiers(model: str) -> dict[int, ModelChoice]:
    """For providers that serve one model (e.g. Qwen3 on Bedrock): every tier uses it.
    Routing logic stays in place, so more models can be slotted in later."""
    return {t: ModelChoice(t, model, c.effort) for t, c in TIERS.items()}


def pick(task: Task, touches: set[str] | None = None, tiers: dict[int, ModelChoice] | None = None) -> ModelChoice:
    tiers = tiers or TIERS
    tier = BASE_TIER[task]
    if touches and {t.lower() for t in touches} & SENSITIVE:
        tier = max(tier, 2)
    return tiers[tier]


def escalate(choice: ModelChoice, tiers: dict[int, ModelChoice] | None = None) -> ModelChoice | None:
    return (tiers or TIERS).get(choice.tier + 1)


def needs_escalation(confidence: float | None, disagreement: bool = False) -> bool:
    return disagreement or confidence is None or confidence < CONFIDENCE_FLOOR


def cost_usd(model: str, input_tokens: int, output_tokens: int) -> float:
    pin, pout = PRICES.get(model, (0.0, 0.0))
    return (input_tokens * pin + output_tokens * pout) / 1_000_000
