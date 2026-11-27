"""Draft compliance links for checks that have none (NIST IR 8477 set-theory relationship mapping).

Input per check: its ID, name and guideline. Candidates: PCI DSS v4.0 requirement IDs with short text
(Prowler sections and Security Hub control titles) and DORA articles. The model must pick from the
candidates; anything else is dropped. Every link is written as `status: draft` to
mappings/gap_mapping.yaml and counts as low confidence until a human accepts it (`agentsec review`).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import yaml

from agentsec.agents.llm import run_agent
from agentsec.agents.router import Task, pick
from agentsec.compliance.mapper import req_level
from agentsec.paths import MAPPINGS

GAP_FILE = MAPPINGS / "gap_mapping.yaml"
RELATIONSHIPS = ["equal", "subset_of", "superset_of", "intersects"]

_STR, _NUM = {"type": "string"}, {"type": "number"}
SCHEMA = {"type": "object", "additionalProperties": False, "required": ["checks"], "properties": {"checks": {
    "type": "array", "items": {"type": "object", "additionalProperties": False, "required": ["check_id", "links"],
                               "properties": {"check_id": _STR, "links": {"type": "array", "items": {
                                   "type": "object", "additionalProperties": False,
                                   "required": ["framework", "requirement", "relationship", "rationale", "confidence"],
                                   "properties": {"framework": {"type": "string", "enum": ["PCI", "DORA"]},
                                                  "requirement": _STR,
                                                  "relationship": {"type": "string", "enum": RELATIONSHIPS},
                                                  "rationale": _STR, "confidence": _NUM}}}}}}}}

SYSTEM = (
    "You map infrastructure-as-code security checks to compliance requirements for a regulated fintech, using "
    "the NIST IR 8477 set-theory relationship method. For each check, choose only requirements from the candidate "
    "lists that the check genuinely provides evidence for. For each link give the relationship of the CHECK to the "
    "REQUIREMENT: equal (same scope), subset_of (the check covers part of the requirement, the usual case), "
    "superset_of (the check covers more than the requirement), or intersects (partial overlap). Write a one- or "
    "two-sentence rationale an auditor can follow, and a confidence from 0 to 1. Prefer one to three precise links "
    "over many loose ones. If no requirement fits, return an empty list for that check. Never invent "
    "requirement IDs.")


def candidates(kg) -> tuple[dict[str, str], dict[str, str]]:
    pci: dict[str, str] = {}
    for rid, sec in kg.con.execute(
            "select requirement_id, section from prowler_requirement where framework = 'PCI'").fetchall():
        pci.setdefault(req_level(rid), (sec or "").split(":", 1)[-1].strip()[:110])
    for rid, title in kg.con.execute("""select r.requirement_id, c.title from securityhub_requirement r
            join securityhub_control c using (control_id) where r.framework = 'PCI'""").fetchall():
        key = req_level(rid)
        if not pci.get(key):
            pci[key] = f"(AWS control mapped here: {title[:90]})"
    dora = {rid: name for rid, name in kg.con.execute(
        "select distinct requirement_id, requirement_name from prowler_requirement where framework = 'DORA'").fetchall()}
    return dict(sorted(pci.items())), dict(sorted(dora.items()))


def validate(links: list[dict], pci: dict, dora: dict) -> list[dict]:
    ok = []
    for link in links:
        fw, req = link.get("framework"), str(link.get("requirement", "")).strip()
        if fw == "PCI":
            req = req_level(req.removeprefix("PCI DSS ").removeprefix("Req ").strip())
            if req not in pci:
                continue
        elif fw == "DORA":
            req = req if req.startswith("DORA-") else f"DORA-{req.replace('Article ', 'Art').replace(' ', '')}"
            if req not in dora:
                continue
        else:
            continue
        if link.get("relationship") not in RELATIONSHIPS:
            continue
        ok.append({"framework": fw, "requirement": req, "rel": link["relationship"],
                   "why": str(link.get("rationale", "")).strip(), "confidence": round(float(link.get("confidence") or 0), 2),
                   "status": "draft", "reviewed_by": None, "reviewed_on": None})
    return ok


def draft(client, kg, checks: dict[str, dict], tiers=None, cost_log=None, batch: int = 6, log_fn=print) -> dict:
    """`checks`: {check_id: {"name": ..., "guideline": ...}}. Returns {check_id: [links]}."""
    pci, dora = candidates(kg)
    cand = ("PCI DSS v4.0 candidate requirements (id: short text):\n"
            + "\n".join(f"{k}: {v}" for k, v in pci.items())
            + "\n\nDORA candidate articles:\n" + "\n".join(f"{k}: {v}" for k, v in dora.items()))
    out: dict[str, list[dict]] = {}
    ids = sorted(checks)
    for i in range(0, len(ids), batch):
        part = {c: checks[c] for c in ids[i:i + batch]}
        user = (f"{cand}\n\nChecks to map (each is a Checkov check that FAILS on Terraform code):\n"
                f"{json.dumps(part, indent=1)}")
        res = run_agent(client, pick(Task.MAP_COMPLIANCE, tiers=tiers), SYSTEM, user, [], task="map_gaps",
                        output_schema=SCHEMA, cost_log=cost_log, max_turns=4, on_event=log_fn)
        got = {c["check_id"]: c.get("links", []) for c in (res.output or {}).get("checks", [])} \
            if isinstance(res.output, dict) else {}
        for cid in part:
            out[cid] = validate(got.get(cid, []), pci, dora)
            log_fn(f"  {cid}: {len(out[cid])} draft link(s)")
    return out


def load_gap_file(path: Path = GAP_FILE) -> dict:
    if not path.exists():
        return {"meta": {}, "gaps": {}}
    doc = yaml.safe_load(path.read_text()) or {}
    return {"meta": doc.get("meta", {}), "gaps": doc.get("gaps", {}) or {}}


def save(drafts: dict[str, list[dict]], names: dict[str, str], model: str, path: Path = GAP_FILE) -> None:
    """Merge new drafts into the file. Entries a human already reviewed are never overwritten."""
    doc = load_gap_file(path)
    for cid, links in drafts.items():
        existing = doc["gaps"].get(cid, {})
        kept = [link for link in existing.get("links", []) if link.get("status") != "draft"]
        keys = {(link["framework"], link["requirement"]) for link in kept}
        doc["gaps"][cid] = {"name": names.get(cid, existing.get("name", "")),
                            "links": kept + [link for link in links if (link["framework"], link["requirement"]) not in keys]}
    doc["meta"] = {"method": "NIST IR 8477 set-theory relationship mapping", "drafted_by": model,
                   "updated": datetime.now(UTC).date().isoformat(),
                   "note": "AI drafts. Each link counts as low confidence until a human accepts it with `agentsec review`."}
    path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=120))
