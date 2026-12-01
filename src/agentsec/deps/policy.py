"""The dependency policy from fintech-mvp-definition.md §6.4.

    not reachable            -> document, upgrade on the normal schedule
    reachable, patch exists  -> patch: upgrade (pull request with tests)
    reachable, no patch      -> isolate at infrastructure level (proposal, human approves)
    known malware (OSV MAL-) -> remove, critical, whatever the reachability: it runs at install time
Every decision is recorded with dates as evidence (PCI DSS 6.3.3 expects critical patches within a month).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from agentsec.deps.advisories import Advisory, _version_key
from agentsec.deps.reachability import Reachability


@dataclass
class Decision:
    action: str  # document | patch | isolate | remove
    priority: str  # critical | high | medium | low
    reason: str
    upgrade_to: str | None
    decided_at: str
    requires_human_approval: bool


def priority(adv: Advisory, reach: Reachability) -> str:
    if adv.malicious:
        return "critical"
    if reach.status == "not_imported":
        return "low"
    if adv.in_kev:
        return "critical"
    if (adv.epss or 0) >= 0.1 or reach.status == "symbol_used":
        return "high"
    return "medium"


def decide(adv: Advisory, reach: Reachability) -> Decision:
    now = datetime.now(UTC).isoformat(timespec="seconds")
    prio = priority(adv, reach)
    if adv.malicious:
        return Decision("remove", prio, f"{adv.package} {adv.version} is a known malicious package ({adv.key}). Its "
                        "code runs when it is installed, so reachability does not matter. Remove it, rotate any "
                        "secrets on machines that installed it, and check the build history.", None, now, True)
    newer = [v for v in adv.fixed_versions if _version_key(v) > _version_key(adv.version)]
    target = newer[0] if newer else None
    if reach.status == "not_imported":
        return Decision("document", prio, f"{adv.package} is installed but never imported, so the vulnerable "
                        "code is not reachable from this codebase. Upgrade on the normal schedule.",
                        target, now, False)
    if target:
        how = "the vulnerable symbols are used" if reach.status == "symbol_used" else "the package is imported"
        return Decision("patch", prio, f"Reachable ({how}). Upgrade {adv.package} {adv.version} -> {target}.",
                        target, now, True)
    return Decision("isolate", prio, f"Reachable and no fixed version of {adv.package} exists. Propose infrastructure "
                    "isolation (network policy, WAF rule, reduced permissions, feature off) until a patch ships.",
                    None, now, True)


def combined_upgrade(versions: list[str]) -> str | None:
    """One upgrade must satisfy every advisory on the same package: take the highest target."""
    return max(versions, key=_version_key) if versions else None
