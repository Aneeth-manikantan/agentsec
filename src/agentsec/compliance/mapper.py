"""Map scanner findings to PCI DSS and DORA requirements, with sources and confidence for every link.

Routes (see fintech-mvp-definition.md §4.6 and §10.5):
    Checkov check --crosswalk--> Prowler check          --Prowler mapping-->      PCI DSS / DORA requirement
    Checkov check --crosswalk--> AWS Security Hub control --Security Hub docs-->  PCI DSS v4.0.1 requirement

Links are compared at PCI DSS requirement level (Prowler numbers testing items one level deeper).

Confidence rules:
    high    - at least two independent sources name the requirement, at least one through an `equal` crosswalk
    medium  - one source, through an `equal` crosswalk
    low     - only `intersects` crosswalks
    gap     - no compliance link; candidate for our own NIST IR 8477 gap mapping
Every link also carries `review_status` from the crosswalk (draft until a human approves it).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from agentsec.paths import MAPPINGS

FRAMEWORK_NAMES = {"PCI": "PCI DSS 4.0", "DORA": "DORA"}
_RANK = ["high", "medium", "low"]


def req_level(requirement_id: str) -> str:
    """Aggregate to requirement level: 1.2.5.6 → 1.2.5, A1.1.3.17 → A1.1.3. DORA IDs are unchanged."""
    parts = requirement_id.split(".")
    return ".".join(parts[:3]) if len(parts) > 3 else requirement_id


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
    via_securityhub: list[str] = field(default_factory=list)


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
        return min((link.confidence for link in self.links), key=_RANK.index)


def load_crosswalk(path: Path = MAPPINGS / "checkov_to_prowler.yaml") -> tuple[dict, dict]:
    doc = yaml.safe_load(path.read_text())
    return doc.get("meta", {}), doc.get("crosswalk", {})


class ComplianceMapper:
    def __init__(self, kg, crosswalk_path: Path = MAPPINGS / "checkov_to_prowler.yaml",
                 extra_sources: dict[str, dict[str, set[str]]] | None = None,
                 gap_path: Path | None = MAPPINGS / "gap_mapping.yaml"):
        """`extra_sources`: {source_name: {checkov_check: {requirement_id, ...}}}, for further sources.
        `gap_path`: our own NIST IR 8477 gap mappings. Accepted links count as a source with an `equal`
        relationship; drafts count only as low confidence; rejected links are ignored."""
        self.kg = kg
        self.meta, self.crosswalk = load_crosswalk(crosswalk_path)
        self.extra_sources = extra_sources or {}
        self.gaps: dict = {}
        if gap_path is not None and Path(gap_path).exists():
            self.gaps = (yaml.safe_load(Path(gap_path).read_text()) or {}).get("gaps", {}) or {}

    def map_check(self, check_id: str) -> MappedFinding:
        entry = self.crosswalk.get(check_id)
        if entry is None and check_id not in self.gaps and not any(check_id in m for m in self.extra_sources.values()):
            return MappedFinding(check_id, "unmapped", "Not in the crosswalk yet")
        entry = entry or {}
        review = "reviewed" if entry.get("reviewed_by") else self.meta.get("status", "draft")
        rel_p, rel_sh = entry.get("rel", "none"), entry.get("sh_rel", "none")
        # key -> {"link": ComplianceLink, "rels": {source: rel}}
        merged: dict[tuple[str, str], dict] = {}

        def add(fw: str, req: str, name: str, section: str, source: str, rel: str, via_p=None, via_sh=None,
                status: str | None = None):
            key = (FRAMEWORK_NAMES.get(fw, fw), req_level(req))
            slot = merged.setdefault(key, {"link": ComplianceLink(key[0], key[1], name or "", section or "", [], [],
                                                                  "", status or review), "rels": {}})
            link = slot["link"]
            if rel != "none":
                slot["rels"][source] = "equal" if "equal" in (rel, slot["rels"].get(source)) else rel
            if source not in link.sources:
                link.sources.append(source)
            if via_p and via_p not in link.via_prowler_checks:
                link.via_prowler_checks.append(via_p)
            if via_sh and via_sh not in link.via_securityhub:
                link.via_securityhub.append(via_sh)

        if rel_p != "none":
            for pcheck in entry.get("prowler") or []:
                for fw, reqs in self.kg.compliance_for_prowler_check(pcheck).items():
                    for r in reqs:
                        add(fw, r["requirement_id"], r["requirement_name"], r["section"], "prowler", rel_p, via_p=pcheck)
        if rel_sh != "none":
            for ctrl in entry.get("sh") or []:
                for r in self.kg.securityhub_requirements(ctrl):
                    if r["framework"] == "PCI":
                        add("PCI", r["requirement_id"], r["title"], "", "aws_securityhub", rel_sh, via_sh=ctrl)
        for g in (self.gaps.get(check_id) or {}).get("links", []):
            st = g.get("status", "draft")
            if st == "rejected":
                continue
            accepted = st == "accepted"
            add(g["framework"], g["requirement"], "", g.get("why", "")[:120],
                "agentsec_reviewed" if accepted else "agentsec_draft", "equal" if accepted else "intersects",
                status="reviewed" if accepted else "draft")
        for source, mapping in self.extra_sources.items():
            for req in mapping.get(check_id, set()):
                fw = "DORA" if req.startswith("DORA") else "PCI"
                add(fw, req, "", "", source, "equal")

        for slot in merged.values():
            link, rels = slot["link"], slot["rels"]
            if not any(r == "equal" for r in rels.values()):
                link.confidence = "low"
            else:
                link.confidence = "high" if len(rels) >= 2 else "medium"
        rels_all = ({rel_p, rel_sh} | {r for s in merged.values() for r in s["rels"].values()}) - {"none"}
        relationship = "equal" if "equal" in rels_all else ("intersects" if rels_all else "none")
        mf = MappedFinding(check_id, relationship, entry.get("why", ""))
        mf.links = sorted((s["link"] for s in merged.values()), key=lambda link: (link.framework, link.requirement_id))
        return mf
