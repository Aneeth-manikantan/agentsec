"""Markdown evidence report from a team run."""

from __future__ import annotations

from collections import Counter


def _status(p: dict) -> str:
    v = p.get("skeptic", {}).get("verdict", "?")
    if v != "confirmed":
        return v
    fix = p.get("fix")
    if not fix:
        return "confirmed, not fixed in this run"
    if not fix["diffs"]:
        return "confirmed, fix could not be applied"
    return "fixed (re-attack blocked)" if not fix["recheck"].get("still_possible") else "fix incomplete (still possible)"


def render(result: dict) -> str:
    paths = result["paths"]
    c = result["cost"]
    verdicts = Counter(p.get("skeptic", {}).get("verdict", "?") for p in paths)
    out = [
        "# Security Evidence Report (code-verified)",
        "",
        f"- Repository: `{result['root']}`",
        f"- Run: {result['created_at']} · model `{result['model']}`",
        f"- Scope: {result['resources']} Terraform resources, {result['findings']} scanner findings",
        f"- Attack paths proposed: {len(paths)} · confirmed {verdicts['confirmed']} · rejected {verdicts['rejected']}"
        f" · uncertain {verdicts['uncertain']}",
        f"- Tokens: {c['input_tokens']:,} in / {c['output_tokens']:,} out over {len(c['entries'])} model calls",
        "",
        "> Code-only analysis: paths are verified against the code by a sceptic agent and scanners, not exploited "
        "on live infrastructure. Compliance links are evidence with a source and confidence, not certification. "
        "Crosswalk entries marked `draft` still need human review.",
        "",
        "## Summary",
        "",
        "| ID | Path | Found by | Sceptic | Status | PCI DSS reqs | DORA |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for p in paths:
        comp = p.get("compliance", [])
        pci = sorted({x["requirement_id"].split(".")[0] for x in comp if x["framework"].startswith("PCI")},
                     key=lambda s: (len(s), s))
        dora = sorted({x["requirement_id"].removeprefix("DORA-") for x in p.get("compliance", [])
                       if x["framework"] == "DORA"})
        sk = p.get("skeptic", {})
        out.append(f"| {p['id']} | {p['title']} | {p['found_by']} | {sk.get('verdict')} ({sk.get('confidence', 0):.2f}) "
                   f"| {_status(p)} | {', '.join(pci) or 'gap'} | {', '.join(dora) or '-'} |")
    for p in paths:
        sk = p.get("skeptic", {})
        out += ["", f"## {p['id']}: {p['title']}", "", f"**Goal:** {p['goal']}  ", f"**Entry point:** {p['entry_point']}  ",
                f"**Impact:** {p['impact']}  ", f"**Status:** {_status(p)}", "",
                "| # | Step | Resource | Location | ATT&CK | Checks |", "| --- | --- | --- | --- | --- | --- |"]
        for s in sorted(p.get("steps", []), key=lambda s: s.get("order", 0)):
            loc = f"{s['file']}:{s['start_line']}-{s['end_line']}"
            out.append(f"| {s['order']} | {s['action']} | `{s['resource']}` | `{loc}` "
                       f"| {s['technique_id']} | {', '.join(s.get('evidence_checks', [])) or '-'} |")
        out += ["", f"**Sceptic ({sk.get('verdict')}, confidence {sk.get('confidence', 0):.2f}):** {sk.get('reasons', '')}"]
        fix = p.get("fix")
        if fix:
            d = fix["defender"]
            out += ["", f"**Fix:** {d.get('summary', '')} (breaks the path at step {d.get('breaks_path_at_step')})"]
            if fix["apply_problems"]:
                out.append("Problems applying the fix: " + "; ".join(fix["apply_problems"]))
            if fix["scanner_resolved"]:
                out.append("Scanner findings resolved by the fix: " + ", ".join(fix["scanner_resolved"]))
            rc = fix["recheck"]
            out.append(f"**Re-attack:** {'still possible' if rc.get('still_possible') else 'blocked'} "
                       f"(confidence {rc.get('confidence', 0):.2f}). {rc.get('reasons', '')}")
            for diff in fix["diffs"]:
                out += ["", "```diff", diff.rstrip(), "```"]
        comp = p.get("compliance", [])
        if comp:
            out += ["", "**Compliance evidence:**", "", "| Framework | Requirement | Confidence | Source | Via | Review |",
                    "| --- | --- | --- | --- | --- | --- |"]
            for x in comp:
                out.append(f"| {x['framework']} | {x['requirement_id']} {x['section'][:60]} | {x['confidence']} | "
                           f"{' + '.join(x['sources'])} | {', '.join(x['via_checkov'][:4])} | {x['review_status']} |")
        else:
            out += ["", "**Compliance evidence:** none yet (gap: needs our own NIST IR 8477 mapping)."]
    return "\n".join(out) + "\n"
