"""Evaluate the agent team against CloudGoat scenarios with known attack routes (eval/ground_truth.yaml)."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import yaml

from agentsec.paths import ROOT

GROUND_TRUTH = ROOT / "eval" / "ground_truth.yaml"


def load_ground_truth(path: Path = GROUND_TRUTH) -> dict:
    return yaml.safe_load(path.read_text())


def _resources(path: dict) -> set[str]:
    return {s.get("resource", "").removeprefix("data.") for s in path.get("steps", [])}


def score(result: dict, truth: dict) -> dict:
    """Did a confirmed path follow the intended route? Paths that touch none of the key resources are 'off-route':
    they may still be real weaknesses, so they are counted, not called false."""
    key = set(truth["key_resources"])
    confirmed = [p for p in result["paths"] if p.get("skeptic", {}).get("verdict") == "confirmed"]
    hits = [(p["id"], sorted(_resources(p) & key)) for p in confirmed]
    on_route = [pid for pid, h in hits if len(h) >= truth.get("min_hits", 2)]
    techniques = {s.get("technique_id", "") for p in confirmed for s in p.get("steps", [])}
    expected_t = set(truth.get("techniques", []))
    return {
        "found": bool(on_route),
        "on_route_paths": on_route,
        "best_hits": max((len(h) for _, h in hits), default=0),
        "key_resources": len(key),
        "proposed": len(result["paths"]),
        "confirmed": len(confirmed),
        "off_route_confirmed": sum(1 for _, h in hits if not h),
        "rejected_on_route": sum(1 for p in result["paths"] if p.get("skeptic", {}).get("verdict") != "confirmed"
                                 and len(_resources(p) & key) >= truth.get("min_hits", 2)),
        "fixes_blocked": sum(1 for p in result["paths"] if (p.get("fix") or {}).get("status") == "blocked"),
        "fixes_tried": sum(1 for p in result["paths"] if p.get("fix")),
        "technique_overlap": sorted(t for t in expected_t if any(x == t or x.startswith(t + ".") for x in techniques)),
        "tokens": result["cost"]["input_tokens"] + result["cost"]["output_tokens"],
    }


def render(rows: dict[str, dict], model: str, budget: int) -> str:
    found = sum(r["found"] for r in rows.values())
    tokens = sum(r["tokens"] for r in rows.values())
    out = [f"# Evaluation on CloudGoat ({datetime.now():%Y-%m-%d %H:%M})", "",
           f"- Model: `{model}` · budget per scenario {budget:,} tokens · total used {tokens:,}",
           f"- **Intended route found in {found} of {len(rows)} scenarios**", "",
           "| Scenario | Found | Key resources hit | Proposed | Confirmed | Off-route confirmed | On-route rejected "
           "| Fixes blocked | Techniques matched | Tokens |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for name, r in rows.items():
        out.append(f"| {name} | {'yes' if r['found'] else 'no'} | {r['best_hits']}/{r['key_resources']} | {r['proposed']} "
                   f"| {r['confirmed']} | {r['off_route_confirmed']} | {r['rejected_on_route']} "
                   f"| {r['fixes_blocked']}/{r['fixes_tried']} | {', '.join(r['technique_overlap']) or '-'} "
                   f"| {r['tokens']:,} |")
    out += ["", "Off-route confirmed paths touch none of the scenario's key resources. They may still be real "
                "weaknesses (CloudGoat code has others), so read them before calling them false alarms."]
    return "\n".join(out) + "\n"


def run_eval(client, kg, tiers, scenarios: list[str] | None, budget: int, out_dir: Path, log_fn=print) -> Path:
    from agentsec.agents.team import run_team

    gt = load_ground_truth()
    root = ROOT / gt["root"]
    names = scenarios or list(gt["scenarios"])
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = {}
    for name in names:
        truth = gt["scenarios"][name]
        log_fn(f"===== {name}: {truth['route'][:100]}...")
        target = ROOT / truth["path"] if truth.get("path") else root / name / "terraform"
        result = run_team(client, target, kg, out_dir / name, tiers=tiers, log_fn=log_fn, token_budget=budget)
        rows[name] = score(result, truth)
        log_fn(f"===== {name}: found={rows[name]['found']} tokens={rows[name]['tokens']:,}")
    (out_dir / "scores.json").write_text(json.dumps(rows, indent=2))
    report = out_dir / "eval.md"
    report.write_text(render(rows, getattr(client, "model_id", "?"), budget))
    return report
