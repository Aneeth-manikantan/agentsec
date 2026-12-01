"""The agent team: parallel attackers → sceptics → defenders → re-attack → compliance evidence.

Code-only mode: agents reason over the Terraform code, the scanner findings and the knowledge graph.
Nothing is deployed. Attack paths are "code-verified", not exploit-verified.
"""

from __future__ import annotations

import difflib
import json
import re
import shutil
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import hcl2

from agentsec.agents.llm import CostLog
from agentsec.agents.llm import run_agent as _run_agent
from agentsec.agents.router import Task, pick
from agentsec.agents.tools import code_tools, knowledge_tools
from agentsec.compliance.mapper import ComplianceMapper, req_level
from agentsec.iac.checkov_runner import run_checkov
from agentsec.iac.context import context_for, reference_graph
from agentsec.iac.terraform import load_inventory

_EVENT_SINK = None


_LOCAL = threading.local()  # per-thread token allowance for the agent running in that thread


def run_agent(*args, **kwargs):
    return _run_agent(*args, on_event=_EVENT_SINK, agent_budget=getattr(_LOCAL, "budget", None), **kwargs)


def _with_budget(budget: int | None, fn, *args, **kwargs):
    _LOCAL.budget = budget
    try:
        return fn(*args, **kwargs)
    finally:
        _LOCAL.budget = None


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
# Added when the repository's application code has reachable dependency vulnerabilities (phase C).
APP_FOCUS = ("application entry points: vulnerable libraries in the code that a cloud resource runs (see the "
             "dependency findings), how an outsider reaches that code (public URLs, load balancers, open ports), "
             "and what the workload's role then lets an attacker do")
_DEPS: list[dict] = []  # dependency findings for the current run; read by prompts and tools
_GRAPH = None  # GraphIndex for the current run (knowledge graph + this repository's setup)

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


def _deps_text() -> str:
    from agentsec.deps.linking import summary_for_attackers

    text = summary_for_attackers(_DEPS)
    return (f"\n\nApplication dependency vulnerabilities on workloads (reachability checked in the code):\n{text}"
            if text else "")


def link_dependency_evidence(paths: list[dict], deps: list[dict]) -> int:
    """If a step on a workload names a reachable dependency flaw in its action (CVE ID, advisory ID or the
    package), add that CVE to the step's evidence. Deterministic: the scan, not the model, decides what exists."""
    added = 0
    for p in paths:
        for s in p.get("steps", []):
            res = s.get("resource", "").removeprefix("data.")
            text = f"{s.get('action', '')} {' '.join(s.get('evidence_checks', []))}".lower()
            for d in deps:
                if d["resource"] != res or not _matters(d):
                    continue
                ids = [d["advisory"], *d["cves"]]
                if any(i.lower() in text for i in ids) or d["package"].lower() in text:
                    cid = next((c for c in ids if c.startswith("CVE-")), d["advisory"])
                    ev = s.setdefault("evidence_checks", [])
                    if cid not in ev:
                        ev.append(cid)
                        s.setdefault("auto_evidence", []).append(cid)
                        added += 1
    return added


def dependency_context(root: Path, path: dict, max_lines: int = 30) -> str:
    """Dependency findings on the path's resources, with the application code where the flaw is used."""
    resources = {s.get("resource", "").removeprefix("data.") for s in path.get("steps", [])}
    deps = [d for d in _DEPS if d["resource"] in resources and _matters(d)]
    if not deps:
        return ""
    root = Path(root).resolve()
    parts = ["Dependency scan results for resources on this path (from lockfiles, OSV and a static reachability "
             "check of the application code, not from Terraform):"]
    shown: set[str] = set()
    for d in deps:
        parts.append(f"- {d['resource']} runs {d['source']}/ with {d['package']} {d['version']}: {d['advisory']} "
                     f"({d['summary'][:100]}); reachability {d['reachability']}; fixed in "
                     f"{', '.join(d['fixed_versions']) or 'no fix yet'}")
        for loc in d["hits"][:1] or d["imports"][:1]:
            file, _, line = loc.rpartition(":")
            f = (root / file).resolve()
            if file in shown or root not in f.parents or not f.is_file():
                continue
            shown.add(file)
            lines = f.read_text(errors="replace").splitlines()
            n = int(line or 1)
            a, b = max(1, n - max_lines // 2), min(len(lines), n + max_lines // 2)
            parts.append(f"  Code ({file}):\n" + "\n".join(f"  {i}: {lines[i - 1]}" for i in range(a, b + 1)))
    return "\n".join(parts)


def _graph_text(inventory, findings, limit: int = 40) -> str:
    """GraphRAG context: one line per relevant resource, built by walking the knowledge graph."""
    if _GRAPH is None:
        return ""
    relevant = {f.resource for f in findings} | {d["resource"] for d in _DEPS}
    lines = [x for x in (_GRAPH.resource_summary(r.checkov_address) for r in inventory
                         if r.checkov_address in relevant) if x][:limit]
    return ("\n\nKnowledge graph context (service, techniques that typically target it, PCI DSS rules its failing "
            "checks touch, vulnerable code it runs). Use the graph tools to follow links further:\n"
            + "\n".join(f"- {x}" for x in lines)) if lines else ""


def graph_tools() -> list:
    from agentsec.agents.llm import Tool

    def _need():
        if _GRAPH is None:
            raise RuntimeError("knowledge graph not loaded for this run")
        return _GRAPH

    from agentsec.kg.graph import KINDS

    def _kinds(kinds: str) -> list[str] | None:
        ks = [k.strip().lower() for k in (kinds or "").split(",") if k.strip()]
        bad = [k for k in ks if k not in KINDS]
        if bad:
            raise ValueError(f"unknown kind(s) {bad}; use: {', '.join(KINDS)}")
        return ks or None

    def neighbourhood(node: str, kinds: str):
        g = _need()
        nid = g.resolve(node)
        out = g.neighbourhood(nid, _kinds(kinds))
        return out or f"{nid} has no links" + (f" to kinds {kinds}" if kinds else "")

    def paths(start: str, target_kind: str, max_hops: int):
        g = _need()
        nid = g.resolve(start)
        _kinds(target_kind)
        hops = max(1, min(int(max_hops or 4), 6))
        found = [g.render_path(p) for p in g.paths(nid, target_kind.strip().lower(), hops)]
        return found or (f"No path from {nid} to any {target_kind} node within {hops} hops. Note: attack techniques "
                         "are not linked straight to PCI DSS (that link is too broad to be evidence); go from a "
                         "resource or a failing check instead.")

    def search(query: str, kinds: str):
        if not (query or "").strip():
            raise ValueError("query is empty")
        return _need().search(query, _kinds(kinds)) or f"No matches for '{query}'"

    obj = lambda props: {"type": "object", "properties": props, "required": list(props),  # noqa: E731
                         "additionalProperties": False}
    s = {"type": "string"}
    kinds = "Node kinds: res (this repository's resources, e.g. res:aws_s3_bucket.data), technique, cve, cwe, capec, " \
            "aws, pci, dora, nist, cri, prowler, sh, checkov. IDs look like technique:T1530, pci:7.2.1."
    return [
        Tool("graph_neighbourhood", f"Everything directly linked to a node in the knowledge graph. {kinds} "
             "kinds: comma-separated filter, or empty.", obj({"node": s, "kinds": s}), neighbourhood),
        Tool("graph_paths", f"Shortest chains of links from a node to nodes of a kind (e.g. from a resource to "
             f"technique or pci). {kinds}", obj({"start": s, "target_kind": s, "max_hops": {"type": "integer"}}), paths),
        Tool("search_knowledge", f"Keyword search over the knowledge graph's text (techniques, CVEs, weaknesses, "
             f"attack patterns, AWS controls, requirements). {kinds} kinds: comma-separated filter, or empty.",
             obj({"query": s, "kinds": s}), search),
    ]


def attacker(client, focus: str, inventory, findings, tools, log, tiers=None, max_paths: int = 3) -> list[dict]:
    focus_text = APP_FOCUS if focus == "application" else ATTACKER_FOCUS[focus]
    system = (f"{FRAME}\nYou are an attacker agent. Your focus: {focus_text}. Find realistic, multi-step "
              "attack paths an external attacker or a low-privileged insider could follow, chaining weaknesses across "
              "resources. Each step must name the resource, file, lines, the ATT&CK technique and the evidence IDs "
              "that support it: scanner check IDs (CKV_...) and, for a step that exploits a vulnerable library, its "
              "CVE ID (empty list if none). Prefer fewer, well-grounded paths over many speculative ones.")
    user = (f"Repository resources and the scanner checks they fail:\n{_context(inventory, findings)}{_deps_text()}"
            f"{_graph_text(inventory, findings)}\n\n"
            f"Read the relevant code, then report up to {max_paths} attack paths for your focus.")
    res = run_agent(client, pick(Task.CHAIN_ATTACK, tiers=tiers), system, user, tools, task=f"attacker:{focus}",
                    output_schema=ATTACK_SCHEMA, cost_log=log, max_turns=25)
    paths = (res.output or {}).get("paths", []) if isinstance(res.output, dict) else []
    for p in paths:
        p["found_by"] = focus
    return paths


def cited_code(root: Path, path: dict, max_lines: int = 60) -> str:
    """The code each step cites, pasted into the prompt so a reviewer can judge it without tool calls."""
    root = Path(root).resolve()
    blocks = []
    for s in sorted(path.get("steps", []), key=lambda s: s.get("order", 0)):
        f = (root / str(s.get("file", ""))).resolve()
        if root not in f.parents or not f.is_file():
            blocks.append(f"Step {s.get('order')}: cited file `{s.get('file')}` does not exist")
            continue
        lines = f.read_text(errors="replace").splitlines()
        a = max(1, int(s.get("start_line") or 1))
        b = min(len(lines), int(s.get("end_line") or a), a + max_lines - 1)
        body = "\n".join(f"{i}: {lines[i - 1]}" for i in range(a, b + 1)) if a <= len(lines) else "(lines out of range)"
        blocks.append(f"Step {s.get('order')}: {s.get('file')}:{a}-{b}\n{body}")
    return "\n\n".join(blocks)


def skeptic(client, path: dict, tools, log, tiers=None, root: Path | None = None) -> dict:
    system = (f"{FRAME}\nYou are a sceptical reviewer. Your job is to REJECT attack paths that the code does not "
              "support. Check every cited line. A step holds only if the code at that location really has the "
              "weakness claimed and the step really leads to the next one. Rejected or uncertain is a good outcome "
              "when the evidence is weak. The cited code is included below; use the tools only if you need more.")
    user = f"Check this attack path step by step:\n{json.dumps(path, indent=1)}"
    if root is not None:
        user += f"\n\nThe code each step cites:\n{cited_code(root, path)}"
        user += ("\n\nRelated code. Facts that make a step work often live here, not in the cited lines: "
                 "attachments that link a policy to a user or role, policy documents loaded with file(), "
                 "provisioner commands that create resources outside Terraform (for example extra policy "
                 "versions). Check it before rejecting a step for 'missing' evidence.\n"
                 + context_for(root, load_inventory(root), {s.get("resource", "") for s in path.get("steps", [])}))
        dep_ctx = dependency_context(root, path)
        if dep_ctx:
            user += ("\n\n" + dep_ctx + "\nA step that exploits one of these libraries is supported by this scan "
                     "and code; do not reject it only because Terraform alone does not show it.")
    res = run_agent(client, pick(Task.SKEPTIC, {"iam"}, tiers=tiers), system, user, tools, task="skeptic",
                    output_schema=SKEPTIC_SCHEMA, cost_log=log, max_turns=20)
    return res.output if isinstance(res.output, dict) else {"verdict": "uncertain", "confidence": 0,
                                                            "step_checks": [], "reasons": f"no result ({res.stop_reason})"}


def defender(client, path: dict, tools, log, tiers=None, feedback: str | None = None, round_no: int = 1,
             root: Path | None = None) -> dict:
    system = (f"{FRAME}\nYou are a defender agent. Propose the smallest Terraform change that breaks this attack path, "
              "preferring the step that blocks it most reliably. Express each change as an exact text replacement: "
              "`find` must be copied verbatim from the file as it is NOW (read it first with read_file_lines, and copy "
              "whole lines without the line-number prefix) and appear exactly once; `replace` is the new text. "
              "Keep the code valid HCL and do not change unrelated resources.")
    user = f"Attack path to break:\n{json.dumps(path, indent=1)}"
    deps = [d for d in _DEPS if d["resource"] in {s.get("resource", "") for s in path.get("steps", [])}
            and _matters(d)]
    if deps:
        user += ("\n\nDependency vulnerabilities on this path, with the policy decision for each:\n"
                 + "\n".join(f"- {d['source']}: {d['package']} {d['version']} {d['advisory']}: decision "
                             f"{d['decision']['action']}"
                             + (f" (upgrade to {d['decision']['upgrade_to']})" if d['decision']['upgrade_to'] else "")
                             for d in deps)
                 + "\nPolicy: if the decision is remove (known malware), delete that package's line from the "
                   "requirements file. If a fixed version exists, upgrade the pinned version in the requirements file (an "
                   "exact edit of that file). If no fix exists, isolate the workload in Terraform instead (require "
                   "authentication on public endpoints, narrow security groups, cut the role's permissions). You may "
                   "do both. A human approves every change.")
    if root is not None:
        resources = {s.get("resource", "") for s in path.get("steps", [])}
        user += ("\n\nCURRENT CODE. Copy every `find` text exactly from here (it already includes earlier fixes). "
                 "Use these file paths exactly.\n" + context_for(root, load_inventory(root), resources))
        req_files = sorted({f"{d['source']}/requirements.txt" for d in deps
                            if (Path(root) / d["source"] / "requirements.txt").is_file()})
        for rf in req_files:
            user += f"\n\n# {rf}\n{(Path(root) / rf).read_text(errors='replace')}"
    if feedback:
        user += (f"\n\nThis is round {round_no}. Earlier fixes are already applied to the files you can read. "
                 f"Feedback on the previous round:\n{feedback}\nPropose the additional edits needed.")
    res = run_agent(client, pick(Task.FIX, tiers=tiers), system, user, tools, task=f"defender:r{round_no}",
                    output_schema=DEFENDER_SCHEMA, cost_log=log, max_turns=20)
    return res.output if isinstance(res.output, dict) else {"summary": f"no result ({res.stop_reason})",
                                                            "breaks_path_at_step": 0, "edits": []}


def recheck(client, path: dict, patch_diff: str, tools, log, tiers=None, root: Path | None = None) -> dict:
    system = (f"{FRAME}\nYou are the attacker again, re-attacking after a fix. The repository you can read now "
              "includes the fix. Decide honestly whether the attack path (or a trivial variant of it) is still possible.")
    user = f"Original attack path:\n{json.dumps(path, indent=1)}\n\nThe fix that was applied:\n{patch_diff}"
    if root is not None:
        user += ("\n\nThe code around the path as it is NOW, after the fix:\n"
                 + context_for(root, load_inventory(root), {s.get("resource", "") for s in path.get("steps", [])}))
    res = run_agent(client, pick(Task.REVIEW_CODE, {"iam"}, tiers=tiers), system, user, tools, task="recheck",
                    output_schema=RECHECK_SCHEMA, cost_log=log, max_turns=15)
    return res.output if isinstance(res.output, dict) else {"still_possible": True, "confidence": 0,
                                                            "reasons": f"no result ({res.stop_reason})"}


_LINE_PREFIX = re.compile(r"^\s*\d+: ?")


def _replace_once(text: str, find: str, replace: str, ignore_case: bool = False) -> tuple[str | None, str]:
    """Exact match first; then a whitespace-tolerant line match (models often get indentation wrong
    or copy the `NN: ` prefixes from read_file_lines). Returns (new_text or None, how)."""
    if text.count(find) == 1:
        return text.replace(find, replace), "exact"
    want = [_LINE_PREFIX.sub("", ln).strip() for ln in find.strip("\n").splitlines()]
    want = [w for w in want if w]
    if not want:
        return None, "empty `find`"
    lines = text.splitlines(keepends=True)
    stripped = [ln.strip() for ln in lines]
    if ignore_case:  # package names are case-insensitive (PyYAML == pyyaml)
        stripped = [x.lower() for x in stripped]
        want = [w.lower() for w in want]
    hits = []
    for i in range(len(lines)):
        j, k = i, 0
        while j < len(lines) and k < len(want):
            if stripped[j] == "":
                j += 1
                continue
            if stripped[j] != want[k]:
                break
            j, k = j + 1, k + 1
        if k == len(want) and stripped[i] == want[0]:
            hits.append((i, j))
    if len(hits) != 1:
        return None, f"`find` text matches {text.count(find)} times exactly and {len(hits)} times ignoring whitespace"
    i, j = hits[0]
    indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
    new = [_LINE_PREFIX.sub("", ln) for ln in replace.strip("\n").splitlines()]
    body = "".join((indent + ln.lstrip() if ln.strip() else "") + "\n" for ln in new) if replace.strip() else ""
    return "".join(lines[:i]) + body + "".join(lines[j:]), "whitespace-tolerant"


def _validate_file(name: str, text: str) -> str | None:
    """Edits must leave the file valid: HCL for Terraform, pinned `name==version` lines for requirements."""
    if name.endswith(".tf"):
        try:
            hcl2.loads(text)
        except Exception as ex:
            return f"edit produces invalid HCL ({str(ex)[:160]})"
    elif name.startswith("requirements") and name.endswith(".txt"):
        bad = [ln for ln in text.splitlines()
               if ln.strip() and not ln.strip().startswith(("#", "-")) and "==" not in ln]
        if bad:
            return f"requirements must stay pinned with ==; unpinned line: {bad[0][:60]}"
    return None


def _matters(d: dict) -> bool:
    """A dependency finding the agents should see: reachable code, or malware (it runs at install time)."""
    return d["reachability"] != "not_imported" or bool(d.get("malicious"))


def dependency_status(work: Path, deps: list[dict]) -> list[dict]:
    """After a fix, re-check each dependency finding against the (possibly edited) requirements file:
    resolved when the pinned version is now at or above a fixed version. Deterministic: no network."""
    from agentsec.deps.advisories import _version_key
    from agentsec.deps.lockfiles import find_packages

    out = []
    for d in deps:
        pkgs = {p.name: p.version for p in find_packages(Path(work) / d["source"])}
        now = pkgs.get(d["package"])
        # removing the package also resolves it; for malware that is the only fix that counts
        newer = [v for v in d["fixed_versions"] if _version_key(v) > _version_key(d["version"])]
        resolved = now is None or (not d.get("malicious") and any(_version_key(now) >= _version_key(v) for v in newer))
        out.append({"advisory": d["advisory"], "package": d["package"], "was": d["version"], "now": now,
                    "resolved": resolved})
    return out


def apply_edits(work: Path, edits: list[dict]) -> tuple[list[str], list[str]]:
    """Apply text edits to the working copy in place. Returns (files changed, problems)."""
    changed, problems = [], []
    for e in edits:
        target = (work / e["file"]).resolve()
        if work.resolve() not in target.parents or not target.exists():
            problems.append(f"{e['file']}: file not found")
            continue
        before = target.read_text()
        after, how = _replace_once(before, e["find"], e["replace"],
                                   ignore_case=target.name.startswith("requirements"))
        if after is None:
            problems.append(f"{e['file']}: {how} (needs exactly 1). Read the file again and copy the lines verbatim.")
            continue
        problem = _validate_file(target.name, after)
        if problem:
            problems.append(f"{e['file']}: {problem}")
            continue
        target.write_text(after)
        changed.append(e["file"])
    return changed, problems


def repo_diff(original: Path, work: Path) -> list[str]:
    """Unified diffs for every .tf or requirements file that differs between the original and the working copy."""
    diffs = []
    for path in sorted([*work.rglob("*.tf"), *work.rglob("requirements*.txt")]):
        rel = path.relative_to(work)
        before = (original / rel).read_text() if (original / rel).exists() else ""
        after = path.read_text()
        if before != after:
            diffs.append(unified_diff(before, after, str(rel)))
    return diffs


def unified_diff(before: str, after: str, rel: str) -> str:
    """A unified diff that `git apply` and `patch -p1` accept, including files without a final newline."""
    out = []
    for line in difflib.unified_diff(before.splitlines(True), after.splitlines(True), f"a/{rel}", f"b/{rel}"):
        out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


_req_level = req_level  # kept for backwards compatibility


def _dependency_links(step: dict, deps: list[dict]) -> tuple[list[dict], list[str], list[str]]:
    """Links for CVE evidence that the dependency scan confirmed on the step's resource."""
    import yaml

    from agentsec.paths import MAPPINGS

    resource = step.get("resource", "").removeprefix("data.")
    cited = [c for c in step.get("evidence_checks", []) if c.startswith(("CVE-", "GHSA-", "MAL-"))]
    if not cited:
        return [], [], []
    on_res = {c: d for d in deps if d["resource"] == resource for c in [d["advisory"], *d["cves"]]}
    verified = sorted(c for c in cited if c in on_res)
    spec = yaml.safe_load((MAPPINGS / "dependency_mapping.yaml").read_text())
    links = []
    for cid in verified:
        action = on_res[cid]["decision"]["action"]
        for x in spec["links"]:
            if x["when"] and action not in x["when"]:
                continue
            links.append({"framework": "PCI DSS 4.0" if x["framework"] == "PCI" else x["framework"],
                          "requirement": x["requirement"], "section": x["why"][:60], "confidence": "medium",
                          "sources": ["dependency_scan"], "review_status": spec["meta"].get("status", "draft"),
                          "via_checkov": [cid]})
    return links, verified, sorted(set(cited) - set(verified))


def step_compliance(step: dict, findings_by_resource: dict[str, set[str]], mapper, deps: list[dict] | None = None) -> dict:
    """Compliance for one step, from the scanner checks the attacker cited as evidence.
    A cited check counts only if it really fails on the cited resource."""
    resource = step.get("resource", "").removeprefix("data.")
    real = findings_by_resource.get(resource, set())
    cited = [c for c in step.get("evidence_checks", []) if c.startswith("CKV")]
    verified = sorted(c for c in cited if c in real)
    links: dict[tuple[str, str], dict] = {}
    for cid in verified:
        for link in mapper.map_check(cid).links:
            key = (link.framework, _req_level(link.requirement_id))
            entry = links.setdefault(key, {"framework": link.framework, "requirement": key[1],
                                           "section": link.section, "confidence": link.confidence,
                                           "sources": link.sources, "review_status": link.review_status,
                                           "via_checkov": []})
            if cid not in entry["via_checkov"]:
                entry["via_checkov"].append(cid)
            if ["high", "medium", "low"].index(link.confidence) < ["high", "medium", "low"].index(entry["confidence"]):
                entry["confidence"] = link.confidence
    gaps = sorted(c for c in verified if not mapper.map_check(c).links)
    dep_links, dep_ok, dep_bad = _dependency_links(step, deps or [])
    for link in dep_links:
        entry = links.setdefault((link["framework"], link["requirement"]), {**link, "via_checkov": []})
        entry["via_checkov"] = sorted(set(entry["via_checkov"]) | set(link["via_checkov"]))
    return {"verified_checks": verified + dep_ok, "unverified_checks": sorted(set(cited) - set(verified)) + dep_bad,
            "gap_checks": gaps, "links": sorted(links.values(), key=lambda x: (x["framework"], x["requirement"]))}


def path_compliance(path: dict, findings, mapper, deps: list[dict] | None = None) -> list[dict]:
    by_res: dict[str, set[str]] = {}
    for f in findings:
        by_res.setdefault(f.resource, set()).add(f.check_id)
    merged: dict[tuple[str, str], dict] = {}
    for step in path.get("steps", []):
        sc = step_compliance(step, by_res, mapper, deps)
        step["compliance"] = sc
        for link in sc["links"]:
            key = (link["framework"], link["requirement"])
            entry = merged.setdefault(key, {**link, "via_checkov": [], "steps": []})
            entry["via_checkov"] = sorted(set(entry["via_checkov"]) | set(link["via_checkov"]))
            entry["steps"].append(step.get("order"))
    return sorted(merged.values(), key=lambda x: (x["framework"], x["requirement"]))


def fix_path(client, path: dict, root: Path, kg, findings, cost, tiers=None, max_rounds: int = 3,
             log_fn=print) -> dict:
    """Defender ↔ re-attack loop on a working copy. Each round: the defender proposes edits on the current
    code; failures to apply, or a re-attack that still succeeds, go back to the defender as feedback.
    Ends `blocked` or, after `max_rounds`, `needs_human`."""
    rounds: list[dict] = []
    feedback: str | None = None
    status = "needs_human"
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", ".terraform"))
        current = findings
        for r in range(1, max_rounds + 1):
            if cost is not None and cost.exhausted:
                status = "budget_reached"
                log_fn(f"{path['id']}: token budget reached, handing to a human")
                break
            tools = knowledge_tools(kg) + code_tools(work, load_inventory(work), current)
            fix = defender(client, path, tools, cost, tiers, feedback=feedback, round_no=r, root=work)
            changed, problems = apply_edits(work, fix.get("edits", []))
            entry = {"round": r, "defender": fix, "applied_files": changed, "apply_problems": problems}
            rounds.append(entry)
            if not changed:
                feedback = "None of your edits could be applied:\n- " + "\n- ".join(problems or ["no edits proposed"])
                log_fn(f"{path['id']} round {r}: edits not applied, retrying with feedback")
                continue
            current = run_checkov(work)
            ptools = knowledge_tools(kg) + code_tools(work, load_inventory(work), current)
            path_deps = [d for d in _DEPS if d["resource"] in {st.get("resource", "") for st in path.get("steps", [])}
                         and _matters(d)]
            dep_status = dependency_status(work, path_deps)
            entry["dependencies"] = dep_status
            diff = "\n".join(repo_diff(root, work))
            if dep_status:
                diff += "\n\nDependency check after the fix (deterministic):\n" + "\n".join(
                    f"- {x['package']} {x['was']} → {x['now']}: {x['advisory']} "
                    f"{'RESOLVED' if x['resolved'] else 'still vulnerable'}" for x in dep_status)
            rc = recheck(client, path, diff, ptools, cost, tiers, root=work)
            entry["recheck"] = rc
            if not rc.get("still_possible"):
                status = "blocked"
                log_fn(f"{path['id']} round {r}: re-attack blocked")
                break
            feedback = (("Some edits failed: " + "; ".join(problems) + "\n") if problems else "") + \
                f"After your fix the re-attack says the path is STILL POSSIBLE: {rc.get('reasons', '')}"
            log_fn(f"{path['id']} round {r}: still possible, retrying with feedback")
        diffs = repo_diff(root, work)
        before = {(f.check_id, f.resource) for f in findings}
        after = {(f.check_id, f.resource) for f in current}
    return {"status": status, "rounds": rounds, "diffs": diffs,
            "scanner_resolved": sorted(f"{c} on {r}" for c, r in before - after),
            "scanner_new": sorted(f"{c} on {r}" for c, r in after - before)}


# Share of the token budget each phase may use, cumulatively. Attackers cannot starve the later phases.
PHASE_SHARE = {"attack": 0.42, "skeptic": 0.64, "chain": 0.74, "fix": 1.0}


def _path_resources(p: dict) -> set[str]:
    return {s.get("resource", "").removeprefix("data.") for s in p.get("steps", [])} - {""}


def dependency_tools() -> list:
    from agentsec.agents.llm import Tool

    def dependency_findings(resource: str) -> list[dict]:
        keep = ("resource", "source", "package", "version", "advisory", "summary", "fixed_versions", "in_kev",
                "epss", "reachability", "hits", "decision")
        return [{k: d[k] for k in keep} for d in _DEPS if not resource or d["resource"] == resource]

    return [Tool("dependency_findings", "Vulnerable libraries in the application code a resource runs, with "
                 "reachability and the patch/isolate decision. resource may be empty for all.",
                 {"type": "object", "properties": {"resource": {"type": "string"}}, "required": ["resource"],
                  "additionalProperties": False}, dependency_findings)]


FIX_TOKENS = 30000  # rough cost of one defender ↔ re-attack loop; used to size how many paths we try to fix


def select_fixes(confirmed: list[dict], max_fix: int, token_budget: int | None, used: int) -> list[dict]:
    """Which confirmed paths to fix: a confirmed chain covers the paths it was built from, so those are
    skipped; then as many as the remaining budget can realistically afford (at least one)."""
    covered = {pid for p in confirmed if str(p.get("found_by", "")).startswith("chain:")
               for pid in p["found_by"].removeprefix("chain:").split("+")}
    todo = [p for p in confirmed if p.get("id") not in covered]
    n = max_fix
    if token_budget:
        n = max(1, min(max_fix, (token_budget - used) // FIX_TOKENS))
    return todo[:n]


def chain_groups(confirmed: list[dict], graph: dict[str, set[str]], max_groups: int = 3) -> list[list[dict]]:
    """Connected groups of confirmed paths: two paths connect when they share a resource or one of
    them references a resource of the other (one hop in the Terraform reference graph)."""
    from agentsec.iac.context import neighbours

    reach = [(_path_resources(p) | neighbours(graph, _path_resources(p))) for p in confirmed]
    parent = list(range(len(confirmed)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(confirmed)):
        for j in range(i + 1, len(confirmed)):
            if reach[i] & _path_resources(confirmed[j]) or reach[j] & _path_resources(confirmed[i]):
                parent[find(i)] = find(j)
    comps: dict[int, list[dict]] = {}
    for i, p in enumerate(confirmed):
        comps.setdefault(find(i), []).append(p)
    groups = [g for g in comps.values() if len(g) >= 2]
    groups.sort(key=lambda g: -len(set().union(*(_path_resources(p) for p in g))))
    return groups[:max_groups]


def chainer(client, group: list[dict], root: Path, inventory, tools, log, tiers=None) -> dict | None:
    """Join connected confirmed paths into one longer route, if the code supports it."""
    system = (f"{FRAME}\nYou are a chaining agent. You get several attack paths that other agents already confirmed. "
              "They touch connected resources. Decide whether they form ONE longer route an attacker could follow "
              "end to end, for example: leaked credentials in one place → the identity they belong to → what that "
              "identity can reach → credentials or data found there. If they do, return exactly one path with the "
              "steps in attack order (reuse and renumber the existing steps, add only steps the code supports). "
              "If they do not join up, return an empty list.")
    resources = set().union(*(_path_resources(p) for p in group))
    brief = [{k: p[k] for k in ("id", "title", "goal", "entry_point", "steps")} for p in group]
    user = (f"Confirmed paths:\n{json.dumps(brief, indent=1)}"
            f"\n\nCode around them:\n{context_for(root, inventory, resources)}")
    res = run_agent(client, pick(Task.CHAIN_ATTACK, tiers=tiers), system, user, tools, task="chainer",
                    output_schema=ATTACK_SCHEMA, cost_log=log, max_turns=12)
    found = (res.output or {}).get("paths", []) if isinstance(res.output, dict) else []
    if not found:
        return None
    p = found[0]
    p["found_by"] = "chain:" + "+".join(g["id"] for g in group)
    return p


def _share(token_budget: int | None, phase: str, agents: int, used: int = 0) -> int | None:
    """Token allowance for one agent in a phase: whatever is left up to the phase's cumulative cap, split
    evenly. Tokens an earlier phase did not use roll over to the later ones."""
    if not token_budget:
        return None
    return max(0, int(token_budget * PHASE_SHARE[phase]) - used) // max(1, agents)


def run_team(client, root: Path, kg, out_dir: Path, tiers=None, max_fix: int = 4, workers: int = 3, log_fn=print,
             max_rounds: int = 3, token_budget: int | None = None, with_deps: bool = True) -> dict:
    global _EVENT_SINK, _DEPS, _GRAPH
    root = Path(root)
    out_dir.mkdir(parents=True, exist_ok=True)
    _EVENT_SINK = log_fn
    cost = CostLog()

    def phase(name: str) -> None:
        if token_budget:
            cost.budget_tokens = int(token_budget * PHASE_SHARE[name])
            log_fn(f"[budget] {name}: may use up to {cost.budget_tokens:,} tokens in total "
                   f"({cost.used_tokens:,} used so far of {token_budget:,})")

    inventory, findings = load_inventory(root), run_checkov(root)
    log_fn(f"Deterministic layer: {len(inventory)} resources, {len(findings)} scanner findings")
    _DEPS = []
    if with_deps:
        from agentsec.deps.linking import scan_workloads, workloads

        wl = workloads(root, inventory)
        _DEPS = scan_workloads(root, inventory, kg, log_fn=log_fn) if wl else []
        reachable = [d for d in _DEPS if _matters(d)]
        log_fn(f"Dependency layer: {len(wl)} workload(s) running repository code, {len(_DEPS)} advisories, "
               f"{len(reachable)} reachable")
    _GRAPH = None
    try:
        from agentsec.kg.graph import GraphIndex

        _GRAPH = GraphIndex(kg.con)
        _GRAPH.add_environment(inventory, reference_graph(root, inventory), findings, _DEPS)
        log_fn(f"Knowledge graph: {len(_GRAPH.nodes):,} nodes incl. {len(inventory)} of this repository's resources")
    except Exception as e:  # an old database without the graph tables must not stop the run
        log_fn(f"Knowledge graph unavailable ({e}); run `agentsec kg build`")
    tools = knowledge_tools(kg) + code_tools(root, inventory, findings) + dependency_tools() + \
        (graph_tools() if _GRAPH is not None else [])

    focuses = list(ATTACKER_FOCUS) + (["application"] if any(_matters(d) for d in _DEPS)
                                      else [])
    phase("attack")
    log_fn(f"Spawning {len(focuses)} attacker agents in parallel: {', '.join(focuses)}")
    with ThreadPoolExecutor(workers) as pool:
        each = _share(token_budget, "attack", len(focuses), cost.used_tokens)
        futures = {f: pool.submit(_with_budget, each, attacker, client, f, inventory, findings, tools, cost, tiers)
                   for f in focuses}
        paths = [p for f, fut in futures.items() for p in fut.result()]
    for i, p in enumerate(paths, 1):
        p["id"] = f"AP-{i:02d}"
    if _DEPS:
        n = link_dependency_evidence(paths, _DEPS)
        if n:
            log_fn(f"Linked {n} dependency CVE(s) as step evidence (named in the step, confirmed by the scan)")
    log_fn(f"Attackers proposed {len(paths)} paths. Spawning {len(paths)} sceptic agents...")
    phase("skeptic")

    with ThreadPoolExecutor(workers) as pool:
        each = _share(token_budget, "skeptic", len(paths), cost.used_tokens)
        verdicts = list(pool.map(lambda p: _with_budget(each, skeptic, client, p, tools, cost, tiers, root), paths))
    for p, v in zip(paths, verdicts, strict=True):
        p["skeptic"] = v
    confirmed = sorted([p for p in paths if p["skeptic"].get("verdict") == "confirmed"],
                       key=lambda p: -float(p["skeptic"].get("confidence") or 0))
    log_fn(f"Sceptics confirmed {len(confirmed)}, rejected {sum(p['skeptic'].get('verdict') == 'rejected' for p in paths)}, "
           f"uncertain {sum(p['skeptic'].get('verdict') == 'uncertain' for p in paths)}")

    # Chaining: confirmed paths that share a resource, or sit one reference apart (a leaked access key and
    # the user it belongs to), are often pieces of one longer route. A chainer joins them; a sceptic checks it.
    groups = chain_groups(confirmed, reference_graph(root, inventory))
    if groups:
        phase("chain")
        log_fn(f"Chaining: {len(groups)} group(s) of connected confirmed paths: "
               + "; ".join("+".join(p["id"] for p in g) for g in groups))
        each = _share(token_budget, "chain", 2 * len(groups), cost.used_tokens)
        with ThreadPoolExecutor(workers) as pool:
            chained = list(pool.map(lambda g: _with_budget(each, chainer, client, g, root, inventory, tools, cost,
                                                           tiers), groups))
        new = [c for c in chained if c]
        link_dependency_evidence(new, _DEPS)
        for i, c in enumerate(new, 1):
            c["id"] = f"CH-{i:02d}"
        with ThreadPoolExecutor(workers) as pool:
            verdicts = list(pool.map(lambda p: _with_budget(each, skeptic, client, p, tools, cost, tiers, root), new))
        for c, v in zip(new, verdicts, strict=True):
            c["skeptic"] = v
        paths += new
        ok = [c for c in new if c["skeptic"].get("verdict") == "confirmed"]
        log_fn(f"Chainer proposed {len(new)} chained path(s); sceptics confirmed {len(ok)}")
        # A confirmed chain is the fuller route: fix it first, ahead of its pieces.
        confirmed = ok + confirmed

    to_fix = select_fixes(confirmed, max_fix, token_budget, cost.used_tokens)
    skipped = [p["id"] for p in confirmed if p not in to_fix]
    if skipped:
        log_fn(f"Not fixing {', '.join(skipped)} in this run (covered by a confirmed chain, or over the budget)")
    phase("fix")
    log_fn(f"Spawning {len(to_fix)} defender agents, then re-attacking each fix...")
    mapper = ComplianceMapper(kg)

    def fix_one(p: dict) -> dict:
        # each defender or re-attack call may use half of the path's share; the phase cap ends further rounds
        each = _share(token_budget, "fix", 2 * max(1, len(to_fix)), cost.used_tokens)
        return _with_budget(each, fix_path, client, p, root, kg, findings, cost, tiers, max_rounds=max_rounds,
                            log_fn=log_fn)

    with ThreadPoolExecutor(workers) as pool:
        for p, result in zip(to_fix, pool.map(fix_one, to_fix), strict=True):
            p["fix"] = result

    for p in paths:
        p["compliance"] = path_compliance(p, findings, mapper, _DEPS)

    result = {"root": str(root), "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
              "model": getattr(client, "model_id", "?"), "resources": len(inventory), "findings": len(findings),
              "paths": paths, "dependencies": _DEPS, "cost": {"entries": cost.entries, "total_usd": cost.total_usd,
                                       "token_budget": token_budget, "budget_reached": cost.exhausted,
                                       "input_tokens": sum(e["input_tokens"] for e in cost.entries),
                                       "output_tokens": sum(e["output_tokens"] for e in cost.entries)}}
    (out_dir / "team_result.json").write_text(json.dumps(result, indent=2, default=str))
    return result
