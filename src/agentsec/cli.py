"""Command-line entry point: `agentsec ...`."""

from __future__ import annotations

import json

import typer

app = typer.Typer(no_args_is_help=True, help="Compliance-aware agentic security for fintech.")
kg_app = typer.Typer(no_args_is_help=True, help="Knowledge graph commands.")
app.add_typer(kg_app, name="kg")


@kg_app.command("fetch")
def kg_fetch(force: bool = typer.Option(False, help="Re-download even if cached.")):
    """Download the knowledge sources."""
    from agentsec.kg.fetch import fetch_all

    fetch_all(force=force)


@kg_app.command("build")
def kg_build(fetch: bool = typer.Option(True, help="Fetch missing sources first.")):
    """Build data/knowledge.duckdb."""
    from agentsec.kg.build import build
    from agentsec.kg.fetch import fetch_all

    if fetch:
        typer.echo("Fetching sources...")
        fetch_all()
    typer.echo("Building knowledge graph...")
    build()


@kg_app.command("graph")
def kg_graph(start: str = typer.Argument(..., help="Node ID, e.g. technique:T1530, cve:CVE-2021-44228, checkov:CKV_AWS_18"),
             target_kind: str = typer.Argument("pci", help="Kind to find paths to: pci, dora, technique, cwe, ..."),
             max_hops: int = typer.Option(4)):
    """Walk the knowledge graph: shortest chains of links from a node to a kind of node."""
    import duckdb

    from agentsec.kg.graph import GraphIndex
    from agentsec.paths import KG_DB

    g = GraphIndex(duckdb.connect(str(KG_DB), read_only=True))
    start = g.resolve(start)
    for p in g.paths(start, target_kind, max_hops) or [[start]]:
        typer.echo(g.render_path(p))


@kg_app.command("search")
def kg_search(query: str, kinds: str = typer.Option("", help="Comma-separated node kinds to keep.")):
    """Keyword search over the knowledge graph's text."""
    import duckdb

    from agentsec.kg.graph import GraphIndex
    from agentsec.paths import KG_DB

    g = GraphIndex(duckdb.connect(str(KG_DB), read_only=True))
    for h in g.search(query, [k for k in kinds.split(",") if k] or None):
        typer.echo(f"{h['score']:6.2f}  {h['label'][:70]:70}  {h['text'][:80]}")


@kg_app.command("query")
def kg_query(kind: str = typer.Argument(..., help="technique | check | cve | aws | cwe | search"),
             value: str = typer.Argument(...)):
    """Ad-hoc lookups, for debugging."""
    from agentsec.kg.query import KnowledgeGraph

    kg = KnowledgeGraph()
    fn = {"technique": kg.technique, "check": kg.compliance_for_prowler_check, "cve": kg.cve_context,
          "aws": kg.techniques_for_aws_service, "cwe": kg.techniques_for_cwe,
          "search": kg.search_techniques}[kind]
    typer.echo(json.dumps(fn(value), indent=2, default=str))


@app.command("scan")
def scan(path: str = typer.Argument(..., help="Folder with Terraform code."),
         out: str = typer.Option("out/scan.json", help="Where to write the full JSON result.")):
    """Scan Terraform with Checkov and map every finding to PCI DSS and DORA."""
    from collections import Counter
    from dataclasses import asdict
    from pathlib import Path

    from agentsec.compliance.mapper import ComplianceMapper
    from agentsec.iac.checkov_runner import run_checkov
    from agentsec.iac.terraform import load_inventory
    from agentsec.kg.query import KnowledgeGraph

    root = Path(path)
    inventory = load_inventory(root)
    findings = run_checkov(root)
    mapper = ComplianceMapper(KnowledgeGraph())
    mapped = {cid: mapper.map_check(cid) for cid in sorted({f.check_id for f in findings})}

    results = []
    for f in findings:
        m = mapped[f.check_id]
        results.append({**f.to_dict(), "relationship": m.relationship, "confidence": m.confidence,
                        "compliance": [asdict(link) for link in m.links]})
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps({"root": str(root), "resources": len(inventory), "findings": results}, indent=2))

    conf = Counter(r["confidence"] for r in results)
    pci = Counter(link["requirement_id"].split(".")[0] for r in results for link in r["compliance"]
                  if link["framework"].startswith("PCI"))
    dora = Counter(link["requirement_id"] for r in results for link in r["compliance"] if link["framework"] == "DORA")
    typer.echo(f"Resources: {len(inventory)}   Findings: {len(findings)} ({len(mapped)} distinct checks)")
    typer.echo("Compliance confidence per finding: " + ", ".join(f"{k}={v}" for k, v in sorted(conf.items())))
    typer.echo("PCI DSS requirements touched (finding count): "
               + ", ".join(f"Req {k}: {v}" for k, v in sorted(pci.items(), key=lambda x: (len(x[0]), x[0]))))
    typer.echo("DORA articles touched: " + ", ".join(f"{k}: {v}" for k, v in sorted(dora.items())))
    gaps = sorted({(r["check_id"], r["check_name"]) for r in results if r["confidence"] in ("gap",)})
    typer.echo(f"\nNo compliance link yet ({len(gaps)} checks, candidates for our gap mapping):")
    for cid, name in gaps:
        typer.echo(f"  {cid:12} {name[:90]}")
    typer.echo(f"\nFull result: {out}")


def _analyse_deps(root, packages) -> list[dict]:
    """Advisories, reachability and the policy decision for each package (needs network: OSV, EPSS)."""
    from dataclasses import asdict

    from agentsec.deps.advisories import collect
    from agentsec.deps.policy import decide
    from agentsec.deps.reachability import advisory_symbols, analyse
    from agentsec.kg.query import KnowledgeGraph

    kg = KnowledgeGraph()
    results = []
    for adv in collect(packages, kg=kg):
        reach = analyse(root, adv.package, advisory_symbols(f"{adv.summary}\n{adv.details}", adv.package))
        dec = decide(adv, reach)
        ctx = kg.cve_context(adv.key, adv.cwes) if adv.key.startswith("CVE-") else {}
        results.append({"advisory": asdict(adv), "reachability": asdict(reach), "decision": asdict(dec),
                        "attack_techniques": [t["technique_id"] for t in ctx.get("techniques_direct", [])]})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    results.sort(key=lambda r: (order[r["decision"]["priority"]], -(r["advisory"]["epss"] or 0)))
    return results


@app.command("deps")
def deps(path: str = typer.Argument(..., help="Python project folder."),
         out: str = typer.Option("out/deps.json", help="Where to write the full JSON result.")):
    """Check Python dependencies: advisories, exploitation signals, reachability and the policy decision."""
    from pathlib import Path

    from agentsec.deps.lockfiles import find_packages

    root = Path(path)
    packages = find_packages(root)
    typer.echo(f"Packages: {len(packages)} ({', '.join(f'{p.name}=={p.version}' for p in packages)})")
    results = _analyse_deps(root, packages)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps({"root": str(root), "results": results}, indent=2))

    typer.echo(f"Advisories (merged by CVE): {len(results)}\n")
    typer.echo(f"{'priority':9} {'action':9} {'package':10} {'advisory':16} {'KEV':4} {'EPSS':6} reachability")
    for r in results:
        a, d, rc = r["advisory"], r["decision"], r["reachability"]
        where = f" ({rc['symbol_hits'][0]['file']}:{rc['symbol_hits'][0]['line']})" if rc["symbol_hits"] else ""
        epss = f"{a['epss']:.3f}" if a["epss"] is not None else "-"
        mal = "  ⚠ KNOWN MALWARE" if a.get("malicious") else ""
        typer.echo(f"{d['priority']:9} {d['action']:9} {a['package']:10} {a['key']:16} {'yes' if a['in_kev'] else 'no':4} "
                   f"{epss:6} {rc['status']}{where}{mal}")
    typer.echo(f"\nFull result: {out}")


@app.command("sbom")
def sbom(path: str = typer.Argument(..., help="Project folder (Python lockfiles or pinned requirements)."),
         out: str = typer.Option("out/sbom.cdx.json", help="Where to write the CycloneDX JSON."),
         vulns: bool = typer.Option(True, help="Attach advisories, reachability and decisions (needs network).")):
    """Software bill of materials (CycloneDX 1.6): the PCI DSS 6.3.2 inventory of third-party components."""
    from pathlib import Path

    from agentsec.deps import sbom as cdx
    from agentsec.deps.lockfiles import find_packages

    root = Path(path)
    packages = find_packages(root)
    findings = cdx.flat_findings(_analyse_deps(root, packages)) if vulns and packages else []
    doc = cdx.build(root, findings, packages)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(doc, indent=2))
    mal = sum(f.get("malicious", False) for f in findings)
    typer.echo(f"{len(doc['components'])} components, {len(doc.get('vulnerabilities', []))} vulnerabilities"
               + (f", {mal} KNOWN MALWARE" if mal else "") + f"\nSBOM: {out}")


@app.command("attack")
def attack(path: str = typer.Argument(..., help="Folder with Terraform code."),
           provider: str = typer.Option("bedrock", help="bedrock (model from .env) or anthropic."),
           max_fix: int = typer.Option(4, help="How many confirmed paths the defenders fix."),
           max_rounds: int = typer.Option(3, help="Defender/re-attack rounds per path before handing to a human."),
           deps: bool = typer.Option(True, help="Scan application dependencies of workloads (needs network)."),
           token_budget: int = typer.Option(0, help="Hard cap on input+output tokens for the run. 0 = use "
                                            "AGENTSEC_TOKEN_BUDGET from .env, else 450000."),
           out: str = typer.Option("out/team", help="Output folder.")):
    """Run the agent team: parallel attackers, sceptics, defenders, re-attack, compliance evidence."""
    from datetime import datetime
    from pathlib import Path

    from agentsec.agents.router import single_model_tiers
    from agentsec.agents.team import run_team
    from agentsec.kg.query import KnowledgeGraph
    from agentsec.report.evidence import render

    if provider == "bedrock":
        from agentsec.agents.bedrock import BedrockConverseClient

        client = BedrockConverseClient()
        tiers = single_model_tiers(client.model_id)
    else:
        from agentsec.agents.llm import AnthropicClient

        client, tiers = AnthropicClient(), None
    import threading

    out_dir = Path(out) / datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir.mkdir(parents=True, exist_ok=True)
    live = (out_dir / "live.log").open("a", buffering=1)
    lock = threading.Lock()

    def log(msg: str) -> None:
        line = f"[{datetime.now():%H:%M:%S}] {msg}"
        with lock:
            print(line, flush=True)
            live.write(line + "\n")

    import os

    from agentsec.agents.bedrock import load_env

    load_env()
    budget = token_budget or int(os.environ.get("AGENTSEC_TOKEN_BUDGET", "450000").replace("_", "").replace(",", ""))
    log(f"Live log: {out_dir / 'live.log'}  model: {getattr(client, 'model_id', 'claude')}  token budget: {budget:,}")
    result = run_team(client, Path(path), KnowledgeGraph(), out_dir, tiers=tiers, max_fix=max_fix, log_fn=log,
                      max_rounds=max_rounds, token_budget=budget,
                      with_deps=deps)
    from agentsec.deps import sbom as cdx
    from agentsec.report.patches import write_patches

    (out_dir / "sbom.cdx.json").write_text(json.dumps(cdx.build(Path(path), result.get("dependencies") or []), indent=2))
    result["sbom"] = "sbom.cdx.json"
    result["patches"] = write_patches(result, out_dir)
    (out_dir / "report.md").write_text(render(result))
    c = result["cost"]
    typer.echo(f"\nDone. {len(result['paths'])} paths. Tokens {c['input_tokens']:,} in / {c['output_tokens']:,} out "
               f"in {len(c['entries'])} calls.\nReport: {out_dir / 'report.md'}")


def _client(provider: str):
    from agentsec.agents.router import single_model_tiers

    if provider == "bedrock":
        from agentsec.agents.bedrock import BedrockConverseClient

        c = BedrockConverseClient()
        return c, single_model_tiers(c.model_id)
    from agentsec.agents.llm import AnthropicClient

    return AnthropicClient(), None


@app.command("map-gaps")
def map_gaps(scan_json: str = typer.Argument("out/scan.json", help="Output of `agentsec scan`."),
             provider: str = typer.Option("bedrock", help="bedrock (model from .env) or anthropic."),
             token_budget: int = typer.Option(100000, help="Hard cap on tokens for this command."),
             only_missing_pci: bool = typer.Option(True, help="Map checks that have no PCI DSS link yet.")):
    """Draft NIST IR 8477 compliance links for checks without one (written to mappings/gap_mapping.yaml)."""
    from pathlib import Path

    from agentsec.agents.llm import CostLog
    from agentsec.compliance import gap_agent
    from agentsec.compliance.mapper import ComplianceMapper
    from agentsec.kg.query import KnowledgeGraph

    data = json.loads(Path(scan_json).read_text())
    names = {f["check_id"]: {"name": f["check_name"], "guideline": f.get("guideline") or ""} for f in data["findings"]}
    kg = KnowledgeGraph()
    mapper = ComplianceMapper(kg)
    reviewed = gap_agent.load_gap_file()["gaps"]
    todo = {}
    for cid, info in sorted(names.items()):
        has_pci = any(link.framework.startswith("PCI") for link in mapper.map_check(cid).links
                      if link.review_status == "reviewed" or "agentsec_draft" not in link.sources)
        already = any(link.get("status") != "draft" for link in (reviewed.get(cid) or {}).get("links", []))
        if (not has_pci or not only_missing_pci) and not already:
            todo[cid] = info
    typer.echo(f"{len(todo)} checks to map: {', '.join(todo)}")
    client, tiers = _client(provider)
    cost = CostLog(budget_tokens=token_budget)
    drafts = gap_agent.draft(client, kg, todo, tiers=tiers, cost_log=cost, log_fn=typer.echo)
    gap_agent.save(drafts, {c: i["name"] for c, i in todo.items()}, getattr(client, "model_id", "claude"))
    n = sum(len(v) for v in drafts.values())
    typer.echo(f"\n{n} draft links for {sum(1 for v in drafts.values() if v)} of {len(todo)} checks → "
               f"{gap_agent.GAP_FILE}\nTokens used: {cost.used_tokens:,} (budget {token_budget:,}). "
               "Review them with `agentsec review`.")


@app.command("eval")
def evaluate(scenario: list[str] = typer.Option(None, help="Scenario name(s); default: all in eval/ground_truth.yaml."),  # noqa: B008
             provider: str = typer.Option("bedrock", help="bedrock (model from .env) or anthropic."),
             token_budget: int = typer.Option(150000, help="Token budget PER SCENARIO.")):
    """Run the agent team on CloudGoat scenarios and score it against their known attack routes."""
    from datetime import datetime
    from pathlib import Path

    from agentsec.eval.runner import run_eval
    from agentsec.kg.query import KnowledgeGraph

    client, tiers = _client(provider)
    out_dir = Path("out/eval") / datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir.mkdir(parents=True, exist_ok=True)
    live = (out_dir / "live.log").open("a", buffering=1)

    def log(msg: str) -> None:
        line = f"[{datetime.now():%H:%M:%S}] {msg}"
        print(line, flush=True)
        live.write(line + "\n")

    report = run_eval(client, KnowledgeGraph(), tiers, scenario or None, token_budget, out_dir, log_fn=log)
    typer.echo("\n" + report.read_text())


@app.command("review")
def review(reviewer: str = typer.Option(..., prompt="Your name (recorded with each decision)"),
           which: str = typer.Option("gaps", help="gaps (gap_mapping.yaml) or crosswalk (checkov_to_prowler.yaml)."),
           check: str = typer.Option("", help="Only review this check ID.")):
    """Accept, reject or correct draft compliance mappings. Only reviewed links count as audit evidence."""
    from agentsec.compliance import review as rv

    if which == "gaps":
        items = [x for x in rv.gap_drafts() if not check or x["check_id"] == check]
        typer.echo(f"{len(items)} draft gap links to review. [a]ccept / [r]eject / [e]dit requirement / [s]kip / [q]uit\n")
        for x in items:
            typer.echo(f"{x['check_id']}  {x['name']}\n  → {x['framework']} {x['requirement']}  ({x['rel']}, "
                       f"model confidence {x.get('confidence')})\n  why: {x['why']}")
            ans = typer.prompt("  decision", default="s").strip().lower()[:1]
            if ans == "q":
                break
            if ans in ("a", "r", "e"):
                new = typer.prompt("  correct requirement ID") if ans == "e" else None
                note = typer.prompt("  note (optional)", default="", show_default=False)
                rv.decide_gap(x["check_id"], x["requirement"], {"a": "accept", "r": "reject", "e": "edit"}[ans],
                              reviewer, note, new)
                typer.echo("  saved")
    else:
        items = [x for x in rv.crosswalk_drafts() if not check or x["check_id"] == check]
        typer.echo(f"{len(items)} unreviewed crosswalk entries. [a]ccept / [r]eject / [s]kip / [q]uit\n")
        for x in items:
            typer.echo(f"{x['check_id']} → Prowler {x.get('prowler')} ({x.get('rel')}), Security Hub "
                       f"{x.get('sh', [])} ({x.get('sh_rel', 'none')})\n  why: {x.get('why')}")
            ans = typer.prompt("  decision", default="s").strip().lower()[:1]
            if ans == "q":
                break
            if ans in ("a", "r"):
                rv.decide_crosswalk(x["check_id"], {"a": "accept", "r": "reject"}[ans], reviewer)
                typer.echo("  saved")


if __name__ == "__main__":
    app()
