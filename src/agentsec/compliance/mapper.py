"""Map scanner findings to PCI DSS and DORA requirements, with a source and confidence for every link.

Route (see fintech-mvp-definition.md §4.6 and §10.5):
    Checkov check --crosswalk--> Prowler check --Prowler mapping--> PCI DSS / DORA requirement

Confidence rules:
    high    - the crosswalk is `equal` AND at least two independent mapping sources name the requirement
    medium  - the crosswalk is `equal` and one mapping source names the requirement
    low     - the crosswalk is only `intersects`
    gap     - no compliance link; candidate for our own NIST IR 8477 gap mapping
Every link also carries `review_status` from the crosswalk (draft until a human approves it).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from agentsec.paths import MAPPINGS

FRAMEWORK_NAMES = {"PCI": "PCI DSS 4.0", "DORA": "DORA"}


@dataclass
class ComplianceLink:
    framework: str
    requirement_id: str
    requirement_name: str
    section: str
    via_prowler_checks: list[str]
    sources: list[str]
    confidence: str
    review_status: str


@dataclass
class MappedFinding:
    check_id: str
    relationship: str  # equal | intersects | none | unmapped
    rationale: str
    links: list[ComplianceLink] = field(default_factory=list)

    @property
    def confidence(self) -> str:
        if not self.links:
            return "gap"
        order = ["high", "medium", "low"]
        return min((link.confidence for link in self.links), key=order.index)


def load_crosswalk(path: Path = MAPPINGS / "checkov_to_prowler.yaml") -> tuple[dict, dict]:
    doc = yaml.safe_load(path.read_text())
    return doc.get("meta", {}), doc.get("crosswalk", {})


class ComplianceMapper:
    def __init__(self, kg, crosswalk_path: Path = MAPPINGS / "checkov_to_prowler.yaml",
                 extra_sources: dict[str, dict[str, set[str]]] | None = None):
        """`extra_sources`: {source_name: {prowler_check: {requirement_id, ...}}} for agreement voting,
        e.g. an AWS Security Hub mapping once it is added."""
        self.kg = kg
        self.meta, self.crosswalk = load_crosswalk(crosswalk_path)
        self.extra_sources = extra_sources or {}

    def map_check(self, check_id: str) -> MappedFinding:
        entry = self.crosswalk.get(check_id)
        if entry is None:
            return MappedFinding(check_id, "unmapped", "Not in the crosswalk yet")
        rel = entry.get("rel", "none")
        review = "reviewed" if entry.get("reviewed_by") else self.meta.get("status", "draft")
        mf = MappedFinding(check_id, rel, entry.get("why", ""))
        merged: dict[tuple[str, str], ComplianceLink] = {}
        for pcheck in entry.get("prowler") or []:
            for fw, reqs in self.kg.compliance_for_prowler_check(pcheck).items():
                for r in reqs:
                    key = (fw, r["requirement_id"])
                    link = merged.get(key)
                    if link is None:
                        sources = ["prowler"] + [s for s, m in self.extra_sources.items()
                                                 if r["requirement_id"] in m.get(pcheck, set())]
                        link = merged[key] = ComplianceLink(
                            FRAMEWORK_NAMES.get(fw, fw), r["requirement_id"], r["requirement_name"] or "",
                            r["section"] or "", [], sources, "", review)
                    if pcheck not in link.via_prowler_checks:
                        link.via_prowler_checks.append(pcheck)
        for link in merged.values():
            if rel != "equal":
                link.confidence = "low"
            else:
                link.confidence = "high" if len(link.sources) >= 2 else "medium"
        mf.links = sorted(merged.values(), key=lambda link: (link.framework, link.requirement_id))
        return mf
