"""Connect application dependencies to the cloud resources that run them (ROADMAP phase C).

A Lambda function built from `data.archive_file` with `source_dir = "../app"` runs the code in app/. Its
dependency vulnerabilities are then facts about that Lambda: if the Lambda is internet-facing and the
vulnerable code is reachable, that is an entry point attackers can chain with the infrastructure.
"""

from __future__ import annotations

import re
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from agentsec.deps.advisories import collect
from agentsec.deps.lockfiles import find_packages
from agentsec.deps.policy import decide
from agentsec.deps.reachability import advisory_symbols, analyse

_ARCHIVE_REF = re.compile(r"data\.archive_file\.([\w-]+)")
_PATH_VARS = re.compile(r"\$\{path\.(?:module|root|cwd)\}/?")


def _resolve(tf_file: Path, value: str) -> Path:
    return (tf_file.parent / _PATH_VARS.sub("", value)).resolve()


def workloads(root: Path, inventory) -> list[dict]:
    """Resources that run code from this repository: {resource, source, via}. Source is relative to root."""
    root = Path(root).resolve()
    archives = {r.name: r for r in inventory if r.kind == "data" and r.type == "archive_file"}
    out = []
    for r in inventory:
        if r.kind != "resource":
            continue
        text = str(r.attributes)
        for name in sorted(set(_ARCHIVE_REF.findall(text))):
            arc = archives.get(name)
            if arc is None:
                continue
            src = arc.attributes.get("source_dir") or arc.attributes.get("source_file")
            if not src:
                continue
            path = _resolve(root / arc.file, str(src))
            if path.is_file():
                path = path.parent
            if root in path.parents or path == root:
                out.append({"resource": r.checkov_address, "source": str(path.relative_to(root)),
                            "via": f"data.archive_file.{name}"})
    return out


def scan_workloads(root: Path, inventory, kg=None, client=None, log_fn=print) -> list[dict]:
    """Dependency findings per workload, with reachability and the policy decision.
    Needs network access (OSV, EPSS); on failure returns [] and logs why."""
    root = Path(root)
    found = []
    for w in workloads(root, inventory):
        src = root / w["source"]
        packages = find_packages(src)
        if not packages:
            continue
        try:
            advisories = collect(packages, kg=kg, client=client)
        except Exception as e:  # network or API trouble must not stop the infrastructure review
            log_fn(f"Dependency scan of {w['source']} failed: {e}")
            continue
        flagged = datetime.now(UTC).isoformat(timespec="seconds")
        for adv in advisories:
            reach = analyse(src, adv.package, advisory_symbols(f"{adv.summary}\n{adv.details}", adv.package))
            dec = decide(adv, reach)
            found.append({
                "resource": w["resource"], "source": w["source"], "package": adv.package, "version": adv.version,
                "advisory": adv.key, "cves": adv.cves, "summary": adv.summary[:200],
                "fixed_versions": adv.fixed_versions, "in_kev": adv.in_kev, "epss": adv.epss,
                "malicious": adv.malicious,
                "reachability": reach.status,
                "hits": [f"{w['source']}/{h.file}:{h.line}" for h in reach.symbol_hits][:5],
                "imports": [f"{w['source']}/{h.file}:{h.line}" for h in reach.imports][:3],
                "decision": asdict(dec), "flagged_at": flagged,
            })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    found.sort(key=lambda f: (order[f["decision"]["priority"]], -(f["epss"] or 0)))
    return found


def summary_for_attackers(findings: list[dict], limit: int = 12) -> str:
    """Compact text: reachable dependency vulnerabilities and the resource each runs on."""
    lines = []
    for f in [x for x in findings if x["reachability"] != "not_imported" or x.get("malicious")][:limit]:
        where = f["hits"][0] if f["hits"] else (f["imports"][0] if f["imports"] else f["source"])
        mal = "KNOWN MALWARE (runs at install time): " if f.get("malicious") else ""
        lines.append(f"- {mal}{f['resource']} runs {f['source']}/ which uses {f['package']} {f['version']}: {f['advisory']} "
                     f"({f['summary'][:90]}). Reachability: {f['reachability']} at {where}. KEV: "
                     f"{'yes' if f['in_kev'] else 'no'}, EPSS: {f['epss'] if f['epss'] is not None else '?'}, "
                     f"fixed in: {', '.join(f['fixed_versions'][:3]) or 'no fix yet'}")
    return "\n".join(lines)
