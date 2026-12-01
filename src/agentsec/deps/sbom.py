"""Software bill of materials (CycloneDX 1.6 JSON) for the Python packages in a repository.

PCI DSS 4.0 requirement 6.3.2 asks for an inventory of bespoke and third-party software components, so that
vulnerabilities in them can be managed. This is that inventory, with our advisory findings attached as
CycloneDX `vulnerabilities` (OSV ID, KEV, EPSS, reachability and the policy decision as the analysis)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from agentsec.deps.lockfiles import Package, find_packages

SPEC = "1.6"


def purl(name: str, ver: str) -> str:
    return f"pkg:pypi/{name}@{ver}"


def _tool_version() -> str:
    try:
        return version("agentsec")
    except PackageNotFoundError:
        return "0"


def _analysis(f: dict) -> dict:
    """CycloneDX analysis from our reachability and decision. We never claim `exploitable` from a scan alone,
    except for malware, which needs no code path: it runs when installed."""
    dec = f.get("decision") or {}
    if f.get("malicious"):
        return {"state": "exploitable", "detail": dec.get("reason", "Known malicious package.")}
    if f.get("reachability") == "not_imported":
        return {"state": "not_affected", "justification": "code_not_reachable", "detail": dec.get("reason", "")}
    return {"state": "in_triage", "detail": dec.get("reason", ""),
            **({"response": ["update"]} if dec.get("action") == "patch" else {})}


def _vulnerability(f: dict, refs: dict[tuple[str, str], str]) -> dict | None:
    ref = refs.get((f["package"], f["version"]))
    if ref is None:
        return None
    vid = f["advisory"]
    v = {"bom-ref": f"vuln:{vid}:{ref}", "id": vid,
         "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{vid}"},
         "description": f.get("summary", ""),
         "affects": [{"ref": ref}],
         "analysis": _analysis(f),
         "properties": [{"name": "agentsec:reachability", "value": f.get("reachability", "")},
                        {"name": "agentsec:kev", "value": str(bool(f.get("in_kev"))).lower()},
                        {"name": "agentsec:malicious", "value": str(bool(f.get("malicious"))).lower()}]}
    others = [c for c in f.get("cves", []) if c != vid]
    if others:
        v["references"] = [{"id": c, "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{c}"}}
                           for c in others]
    if f.get("epss") is not None:
        v["properties"].append({"name": "agentsec:epss", "value": f"{f['epss']:.5f}"})
    if f.get("fixed_versions"):
        v["recommendation"] = f"Fixed in: {', '.join(f['fixed_versions'][:5])}"
    if f.get("flagged_at"):
        v["created"] = f["flagged_at"]
    return v


def build(root: Path, findings: list[dict] | None = None, packages: list[Package] | None = None,
          name: str | None = None) -> dict:
    """CycloneDX document. `findings` are flat dependency findings (as from `scan_workloads` or `flat_findings`)."""
    root = Path(root)
    packages = find_packages(root) if packages is None else packages
    refs: dict[tuple[str, str], str] = {}
    components = []
    for p in packages:
        ref = purl(p.name, p.version)
        if ref in refs.values():
            continue
        refs[(p.name, p.version)] = ref
        components.append({"type": "library", "bom-ref": ref, "name": p.name, "version": p.version, "purl": ref,
                           "properties": [{"name": "agentsec:source_file", "value": p.source_file}]})
    app_ref = f"app:{name or root.resolve().name}"
    seen, vulns = set(), []
    for f in findings or []:
        v = _vulnerability(f, refs)
        if v and v["bom-ref"] not in seen:
            seen.add(v["bom-ref"])
            vulns.append(v)
    doc = {
        "bomFormat": "CycloneDX", "specVersion": SPEC, "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "agentsec", "version": _tool_version()}]},
            "component": {"type": "application", "bom-ref": app_ref, "name": name or root.resolve().name},
            "properties": [{"name": "agentsec:purpose",
                            "value": "PCI DSS 4.0 6.3.2 inventory of third-party software components"}]},
        "components": components,
        "dependencies": [{"ref": app_ref, "dependsOn": [c["bom-ref"] for c in components]}],
    }
    if vulns:
        doc["vulnerabilities"] = vulns
    return doc


def flat_findings(results: list[dict]) -> list[dict]:
    """`agentsec deps` results (nested advisory / reachability / decision) as flat findings."""
    out = []
    for r in results:
        a = r["advisory"]
        out.append({"package": a["package"], "version": a["version"], "advisory": a["key"], "cves": a["cves"],
                    "summary": a["summary"], "fixed_versions": a["fixed_versions"], "in_kev": a["in_kev"],
                    "epss": a["epss"], "malicious": a.get("malicious", False),
                    "reachability": r["reachability"]["status"], "decision": r["decision"],
                    "flagged_at": r["decision"].get("decided_at")})
    return out
