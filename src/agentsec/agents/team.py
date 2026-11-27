"""The agent team: parallel attackers → sceptics → defenders → re-attack → compliance evidence.

Code-only mode: agents reason over the Terraform code, the scanner findings and the knowledge graph.
Nothing is deployed. Attack paths are "code-verified", not exploit-verified.
"""

from __future__ import annotations

import difflib
import json
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

import hcl2

from agentsec.agents.llm import CostLog
from agentsec.agents.llm import run_agent as _run_agent
from agentsec.agents.router import Task, pick
from agentsec.agents.tools import code_tools, knowledge_tools
from agentsec.compliance.mapper import ComplianceMapper
from agentsec.iac.checkov_runner import run_checkov
from agentsec.iac.terraform import load_inventory

_EVENT_SINK = None


def run_agent(*args, **kwargs):
    return _run_agent(*args, on_event=_EVENT_SINK, **kwargs)


FRAME = ("You are part of an authorised security review of a Terraform repository owned by the requester. "
         "This is static analysis of code only: nothing is deployed or attacked for real. "
         "Ground every claim in the code: cite the exact file and line range, and never invent resources. "
         "Use the tools to read code and to look up MITRE ATT&CK techniques.")

ATTACKER_FOCUS = {
    "identity": "identity and permissions: IAM users, roles, policies, privilege escalation, long-lived credentials",
    "data": "data stores and exfiltration: S3, RDS, Neptune, Elasticsearch/OpenSearch, encryption, public exposure",
    "network": "network exposure and compute: security groups, public endpoints, EC2 metadata, EKS, Lambda, "
               "secrets in code or environment",
}

_STR, _INT, _NUM = {"type": "string"}, {"type": "integer"}, {"type": "number"}


def _obj(props: dict) -> dict:
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


STEP = _obj({"order": _INT, "resource": _STR, "file": _STR, "start_line": _INT, "end_line": _INT,
             "action": _STR, "technique_id": _STR, "evidence_checks": {"type": "array", "items": _STR}})
ATTACK_SCHEMA = _obj({"paths": {"type": "array", "items": _obj({
    "title": _STR, "goal": _STR, "entry_point": _STR, "steps": {"type": "array", "items": STEP},
    "impact": _STR, "confidence": _NUM})}})
SKEPTIC_SCHEMA = _obj({"verdict": {"type": "string", "enum": ["confirmed", "rejected", "uncertain"]},
                       "confidence": _NUM, "step_checks": {"type": "array", "items": _obj(
                           {"order": _INT, "holds": {"type": "boolean"}, "note": _STR})}, "reasons": _STR})
DEFENDER_SCHEMA = _obj({"summary": _STR, "breaks_path_at_step": _INT, "edits": {"type": "array", "items": _obj(
    {"file": _STR, "find": _STR, "replace": _STR, "why": _STR})}})
RECHECK_SCHEMA = _obj({"still_possible": {"type": "boolean"}, "confidence": _NUM, "reasons": _STR})


def _context(inventory, findings) -> str:
    by_res: dict[str, list[str]] = {}
    for f in findings:
        by_res.setdefault(f.resource, []).append(f"{f.check_id} {f.check_name[:70]}")
    lines = []
    for r in inventory:
        checks = by_res.get(r.checkov_address, [])
        lines.append(f"- {r.address} ({r.file}:{r.start_line}-{r.end_line})"
                     + (f" FAILS: {'; '.join(checks)}" if checks else ""))
    return "\n".join(lines)


def attacker(client, focus: str, inventory, findings, tools, log, tiers=None, max_paths: int = 3) -> list[dict]:
    system = (f"{FRAME}\nYou are an attacker agent. Your focus: {ATTACKER_FOCUS[focus]}. Find realistic, multi-step "
              "attack paths an external attacker or a low-privileged insider could follow, chaining weaknesses across "
              "resources. Each step must name the resource, file, lines, the ATT&CK technique and the scanner check "
              "IDs that support it (empty list if none). Prefer fewer, well-grounded paths over many speculative ones.")
    user = (f"Repository resources and the scanner checks they fail:\n{_context(inventory, findings)}\n\n"
            f"Read the relevant code, then report up to {max_paths} attack paths for your focus.")
    res = run_agent(client, pick(Task.CHAIN_ATTACK, tiers=tiers), system, user, tools, task=f"attacker:{focus}",
                    output_schema=ATTACK_SCHEMA, cost_log=log, max_turns=25)
    paths = (res.output or {}).get("paths", []) if isinstance(res.output, dict) else []
    for p in paths:
        p["found_by"] = focus
    return paths


def skeptic(client, path: dict, tools, log, tiers=None) -> dict:
    system = (f"{FRAME}\nYou are a sceptical reviewer. Your job is to REJECT attack paths that the code does not "
              "support. Read every cited line. A step holds only if the code at that location really has the "
              "weakness claimed and the step really leads to the next one. Rejected or uncertain is a good outcome "
              "when the evidence is weak.")
    user = f"Check this attack path step by step:\n{json.dumps(path, indent=1)}"
    res = run_agent(client, pick(Task.SKEPTIC, {"iam"}, tiers=tiers), system, user, tools, task="skeptic",
                    output_schema=SKEPTIC_SCHEMA, cost_log=log, max_turns=20)
    return res.output if isinstance(res.output, dict) else {"verdict": "uncertain", "confidence": 0,
                                                            "step_checks": [], "reasons": f"no result ({res.stop_reason})"}


def defender(client, path: dict, tools, log, tiers=None) -> dict:
    system = (f"{FRAME}\nYou are a defender agent. Propose the smallest Terraform change that breaks this attack path, "
              "preferring the step that blocks it most reliably. Express each change as an exact text replacement: "
              "`find` must be copied verbatim from the file (read it first) and appear exactly once; `replace` is "
              "the new text. Keep the code valid HCL and do not change unrelated resources.")
    user = f"Attack path to break:\n{json.dumps(path, indent=1)}"
    res = run_agent(client, pick(Task.FIX, tiers=tiers), system, user, tools, task="defender",
                    output_schema=DEFENDER_SCHEMA, cost_log=log, max_turns=20)
    return res.output if isinstance(res.output, dict) else {"summary": f"no result ({res.stop_reason})",
                                                            "breaks_path_at_step": 0, "edits": []}


def recheck(client, path: dict, patch_diff: str, tools, log, tiers=None) -> dict:
    system = (f"{FRAME}\nYou are the attacker again, re-attacking after a fix. The repository you can read now "
              "includes the fix. Decide honestly whether the attack path (or a trivial variant of it) is still possible.")
    user = f"Original attack path:\n{json.dumps(path, indent=1)}\n\nThe fix that was applied:\n{patch_diff}"
    res = run_agent(client, pick(Task.REVIEW_CODE, {"iam"}, tiers=tiers), system, user, tools, task="recheck",
                    output_schema=RECHECK_SCHEMA, cost_log=log, max_turns=15)
    return res.output if isinstance(res.output, dict) else {"still_possible": True, "confidence": 0,
                                                            "reasons": f"no result ({res.stop_reason})"}


def apply_edits(src: Path, dest: Path, edits: list[dict]) -> tuple[list[str], list[str]]:
    """Apply text edits to a copy of the repo. Returns (unified diffs, problems)."""
    diffs, problems = [], []
    for e in edits:
        target = (dest / e["file"]).resolve()
        if dest.resolve() not in target.parents or not target.exists():
            problems.append(f"{e['file']}: file not found")
            continue
        before = target.read_text()
        if before.count(e["find"]) != 1:
            problems.append(f"{e['file']}: `find` text occurs {before.count(e['find'])} times (needs exactly 1)")
            continue
        after = before.replace(e["find"], e["replace"])
        try:
            hcl2.loads(after)
        except Exception as ex:  # invalid HCL
            problems.append(f"{e['file']}: edit produces invalid HCL ({str(ex)[:120]})")
            continue
        target.write_text(after)
        diffs.append("".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                                  f"a/{e['file']}", f"b/{e['file']}")))
    return diffs, problems


def _path_checks(path: dict, findings) -> set[str]:
    resources = {s.get("resource", "").removeprefix("data.") for s in path.get("steps", [])}
    ids = {c for s in path.get("steps", []) for c in s.get("evidence_checks", []) if c.startswith("CKV")}
    ids |= {f.check_id for f in findings if f.resource in resources}
    return ids


def run_team(client, root: Path, kg, out_dir: Path, tiers=None, max_fix: int = 4, workers: int = 3, log_fn=print) -> dict:
    global _EVENT_SINK
    root = Path(root)
    out_dir.mkdir(parents=True, exist_ok=True)
    _EVENT_SINK = log_fn
    cost = CostLog()
    inventory, findings = load_inventory(root), run_checkov(root)
    log_fn(f"Deterministic layer: {len(inventory)} resources, {len(findings)} scanner findings")
    tools = knowledge_tools(kg) + code_tools(root, inventory, findings)

    log_fn(f"Spawning {len(ATTACKER_FOCUS)} attacker agents in parallel: {', '.join(ATTACKER_FOCUS)}")
    with ThreadPoolExecutor(workers) as pool:
        futures = {f: pool.submit(attacker, client, f, inventory, findings, tools, cost, tiers) for f in ATTACKER_FOCUS}
        paths = [p for f, fut in futures.items() for p in fut.result()]
    for i, p in enumerate(paths, 1):
        p["id"] = f"AP-{i:02d}"
    log_fn(f"Attackers proposed {len(paths)} paths. Spawning {len(paths)} sceptic agents...")

    with ThreadPoolExecutor(workers) as pool:
        verdicts = list(pool.map(lambda p: skeptic(client, p, tools, cost, tiers), paths))
    for p, v in zip(paths, verdicts, strict=True):
        p["skeptic"] = v
    confirmed = sorted([p for p in paths if p["skeptic"].get("verdict") == "confirmed"],
                       key=lambda p: -float(p["skeptic"].get("confidence") or 0))
    log_fn(f"Sceptics confirmed {len(confirmed)}, rejected {sum(p['skeptic'].get('verdict') == 'rejected' for p in paths)}, "
           f"uncertain {sum(p['skeptic'].get('verdict') == 'uncertain' for p in paths)}")

    to_fix = confirmed[:max_fix]
    log_fn(f"Spawning {len(to_fix)} defender agents, then re-attacking each fix...")
    mapper = ComplianceMapper(kg)

    def fix_one(p: dict) -> dict:
        fix = defender(client, p, tools, cost, tiers)
        with tempfile.TemporaryDirectory() as tmp:
            patched = Path(tmp) / "repo"
            shutil.copytree(root, patched, ignore=shutil.ignore_patterns(".git", ".terraform"))
            diffs, problems = apply_edits(root, patched, fix.get("edits", []))
            fixed_checks: list[str] = []
            re = {"still_possible": True, "confidence": 0, "reasons": "fix could not be applied"}
            if diffs:
                before = {(f.check_id, f.resource) for f in findings}
                after_findings = run_checkov(patched)
                after = {(f.check_id, f.resource) for f in after_findings}
                fixed_checks = sorted(f"{c} on {r}" for c, r in before - after)
                ptools = knowledge_tools(kg) + code_tools(patched, load_inventory(patched), after_findings)
                re = recheck(client, p, "\n".join(diffs), ptools, cost, tiers)
        return {"defender": fix, "diffs": diffs, "apply_problems": problems, "scanner_resolved": fixed_checks,
                "recheck": re}

    with ThreadPoolExecutor(workers) as pool:
        for p, result in zip(to_fix, pool.map(fix_one, to_fix), strict=True):
            p["fix"] = result

    for p in paths:
        links = {}
        for cid in sorted(_path_checks(p, findings)):
            for link in mapper.map_check(cid).links:
                key = (link.framework, link.requirement_id)
                entry = links.setdefault(key, {**asdict(link), "via_checkov": []})
                entry["via_checkov"].append(cid)
        p["compliance"] = sorted(links.values(), key=lambda x: (x["framework"], x["requirement_id"]))

    result = {"root": str(root), "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
              "model": getattr(client, "model_id", "?"), "resources": len(inventory), "findings": len(findings),
              "paths": paths, "cost": {"entries": cost.entries, "total_usd": cost.total_usd,
                                       "input_tokens": sum(e["input_tokens"] for e in cost.entries),
                                       "output_tokens": sum(e["output_tokens"] for e in cost.entries)}}
    (out_dir / "team_result.json").write_text(json.dumps(result, indent=2, default=str))
    return result
