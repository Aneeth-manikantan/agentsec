"""Human review of draft compliance mappings.

Gap mappings (mappings/gap_mapping.yaml): each link is accepted, rejected or edited by a named reviewer.
Crosswalk (mappings/checkov_to_prowler.yaml): each entry gets `reviewed_by` / `reviewed_on`, or is set to
`rel: none` when rejected. The crosswalk is edited line by line so its comments stay intact.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import yaml

from agentsec.compliance.gap_agent import GAP_FILE, load_gap_file
from agentsec.paths import MAPPINGS

CROSSWALK = MAPPINGS / "checkov_to_prowler.yaml"


def _today() -> str:
    return datetime.now(UTC).date().isoformat()


def gap_drafts(path: Path = GAP_FILE) -> list[dict]:
    items = []
    for cid, entry in load_gap_file(path)["gaps"].items():
        for link in entry.get("links", []):
            if link.get("status") == "draft":
                items.append({"check_id": cid, "name": entry.get("name", ""), **link})
    return items


def decide_gap(check_id: str, requirement: str, decision: str, reviewer: str, note: str = "",
               new_requirement: str | None = None, path: Path = GAP_FILE) -> None:
    """decision: accept | reject | edit (edit = accept with a corrected requirement)."""
    if decision not in {"accept", "reject", "edit"}:
        raise ValueError("decision must be accept, reject or edit")
    doc = load_gap_file(path)
    links = doc["gaps"].get(check_id, {}).get("links", [])
    link = next((x for x in links if x["requirement"] == requirement), None)
    if link is None:
        raise KeyError(f"{check_id} has no link to {requirement}")
    if decision == "edit":
        if not new_requirement:
            raise ValueError("edit needs a new requirement")
        link["requirement"] = new_requirement
    link["status"] = "rejected" if decision == "reject" else "accepted"
    link["reviewed_by"], link["reviewed_on"] = reviewer, _today()
    if note:
        link["review_note"] = note
    path.write_text(yaml.safe_dump({"meta": doc["meta"], "gaps": doc["gaps"]}, sort_keys=False,
                                   allow_unicode=True, width=120))


def crosswalk_drafts(path: Path = CROSSWALK) -> list[dict]:
    cw = (yaml.safe_load(path.read_text()) or {}).get("crosswalk", {})
    return [{"check_id": k, **v} for k, v in cw.items() if not v.get("reviewed_by")]


def decide_crosswalk(check_id: str, decision: str, reviewer: str, path: Path = CROSSWALK) -> None:
    """accept → adds reviewed_by/reviewed_on; reject → also sets rel and sh_rel to none."""
    if decision not in {"accept", "reject"}:
        raise ValueError("decision must be accept or reject")
    lines = path.read_text().splitlines(keepends=True)
    pat = re.compile(rf"^(\s+{re.escape(check_id)}:\s+\{{)(.*)(\}}\s*)$")
    for i, line in enumerate(lines):
        m = pat.match(line)
        if not m:
            continue
        body = re.sub(r",\s*reviewed_(by|on): [^,}]*", "", m.group(2))
        if decision == "reject":
            body = re.sub(r"\brel: \w+", "rel: none", body)
            body = re.sub(r"\bsh_rel: \w+", "sh_rel: none", body)
        safe_reviewer = reviewer.replace(",", " ").replace("}", "").strip()
        body += f", reviewed_by: {safe_reviewer}, reviewed_on: {_today()}"
        lines[i] = m.group(1) + body + m.group(3)
        path.write_text("".join(lines))
        yaml.safe_load(path.read_text())  # must still be valid YAML
        return
    raise KeyError(f"{check_id} not found in {path.name}")


def counts(paths: list[dict]) -> dict[str, int]:
    """Draft vs reviewed compliance links across a team result's paths."""
    c = {"reviewed": 0, "draft": 0}
    for p in paths:
        for link in p.get("compliance", []):
            c["reviewed" if link.get("review_status") == "reviewed" else "draft"] += 1
    return c
