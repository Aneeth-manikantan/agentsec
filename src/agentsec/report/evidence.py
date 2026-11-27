"""Markdown evidence report from a team run."""

from __future__ import annotations

from collections import Counter

STATUS_TEXT = {"blocked": "fixed (re-attack blocked)", "needs_human": "needs human (not blocked after retries)",
               "budget_reached": "needs human (token budget reached)"}


def _status(p: dict) -> str:
    v = p.get("skeptic", {}).get("verdict", "?")
    if v != "confirmed":
        return v
    fix = p.get("fix")
    if not fix:
        return "confirmed, not fixed in this run"
    return STATUS_TEXT.get(fix["status"], fix["status"])


def _reqs(comp: list[dict], fw_prefix: str, strip: str = "", top: bool = False) -> str:
    """Requirement list; `top` collapses PCI DSS to top-level requirements (1-12, A1-A3) for the summary."""
    reqs = sorted({(x["requirement"].split(".")[0] if top else x["requirement"]).removeprefix(strip)
                   for x in comp if x["framework"].startswith(fw_prefix)},
                  key=lambda s: [int(t) if t.isdigit() else t for t in s.replace("A", "99.").split(".")])
    return ", ".join(reqs)


def _dependency_section(deps: list[dict]) -> list[str]:
    """Application dependency findings per workload, with the dates PCI DSS 6.3.3 evidence needs."""
    if not deps:
        return []
    out = ["## Application dependencies", "",
           "Vulnerable libraries in code that a cloud resource runs. `flagged` is when this run found it; with the "
           "date a fix is merged, it shows whether the PCI DSS 6.3.3 patch deadline was met.", "",
           "| Resource | Package | Advisory | Reachability | KEV | EPSS | Decision | Flagged |",
           "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for d in deps:
        where = d["hits"][0] if d["hits"] else (d["imports"][0] if d["imports"] else "-")
        dec = d["decision"]
        action = dec["action"] + (f" → {dec['upgrade_to']}" if dec.get("upgrade_to") else "")
        epss = f"{d['epss']:.3f}" if d["epss"] is not None else "-"
        out.append(f"| `{d['resource']}` | {d['package']} {d['version']} | {d['advisory']} | {d['reachability']} "
                   f"({where}) | {'yes' if d['in_kev'] else 'no'} | {epss} | {dec['priority']}: {action} "
                   f"| {d['flagged_at'][:10]} |")
    return out + [""]


def render(result: dict) -> str:
    paths = result["paths"]
    c = result["cost"]
    verdicts = Counter(p.get("skeptic", {}).get("verdict", "?") for p in paths)
    fixes = Counter(p["fix"]["status"] for p in paths if p.get("fix"))
    rc = {"reviewed": 0, "draft": 0}
    for p in paths:
        for link in p.get("compliance", []):
            rc["reviewed" if link.get("review_status") == "reviewed" else "draft"] += 1
    out = [
        "# Security Evidence Report (code-verified)",
        "",
        f"- Repository: `{result['root']}`",
        f"- Run: {result['created_at']} · model `{result['model']}`",
        f"- Scope: {result['resources']} Terraform resources, {result['findings']} scanner findings",
        f"- Attack paths proposed: {len(paths)} · confirmed {verdicts['confirmed']} · rejected {verdicts['rejected']}"
        f" · uncertain {verdicts['uncertain']}",
        f"- Fixes: {fixes['blocked']} blocked on re-attack · {fixes['needs_human']} need a human",
        f"- Compliance links: {rc['reviewed']} reviewed by a human, {rc['draft']} still draft",
        f"- Tokens: {c['input_tokens']:,} in / {c['output_tokens']:,} out over {len(c['entries'])} model calls"
        + (f" (budget {c['token_budget']:,}{', reached' if c.get('budget_reached') else ''})"
           if c.get("token_budget") else ""),
        "",
        "> Code-only analysis: paths are verified against the code by a sceptic agent and scanners, not exploited "
        "on live infrastructure. Compliance links come only from scanner checks the attacker cited for a step AND "
        "that really fail on that resource. They are evidence with a source and confidence, not certification. "
        "Crosswalk entries marked `draft` still need human review.",
        "",
        *_dependency_section(result.get("dependencies") or []),
        "## Summary",
        "",
        "| ID | Path | Found by | Sceptic | Status | PCI DSS (top-level) | DORA |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for p in paths:
        comp = p.get("compliance", [])
        sk = p.get("skeptic", {})
        conf = float(sk.get("confidence") or 0)
        out.append(f"| {p['id']} | {p['title']} | {p['found_by']} | {sk.get('verdict')} ({conf:.2f}) "
                   f"| {_status(p)} | {_reqs(comp, 'PCI', top=True) or 'gap'} | {_reqs(comp, 'DORA', 'DORA-') or '-'} |")
    for p in paths:
        sk = p.get("skeptic", {})
        out += ["", f"## {p['id']}: {p['title']}", "", f"**Goal:** {p['goal']}  ", f"**Entry point:** {p['entry_point']}  ",
                f"**Impact:** {p['impact']}  ", f"**Status:** {_status(p)}", "",
                "| # | Step | Location | ATT&CK | Evidence checks | PCI DSS | DORA |",
                "| --- | --- | --- | --- | --- | --- | --- |"]
        for s in sorted(p.get("steps", []), key=lambda s: s.get("order", 0)):
            sc = s.get("compliance", {})
            ev = ", ".join(sc.get("verified_checks", [])) or "-"
            if sc.get("unverified_checks"):
                ev += f" (not confirmed by scanner: {', '.join(sc['unverified_checks'])})"
            links = sc.get("links", [])
            pci = _reqs(links, "PCI") or ("gap" if sc.get("verified_checks") else "-")
            out.append(f"| {s['order']} | {s['action']} | `{s['resource']}` `{s['file']}:{s['start_line']}-{s['end_line']}` "
                       f"| {s['technique_id']} | {ev} | {pci} | {_reqs(links, 'DORA', 'DORA-') or '-'} |")
        out += ["", f"**Sceptic ({sk.get('verdict')}, confidence {float(sk.get('confidence') or 0):.2f}):** "
                    f"{sk.get('reasons', '')}"]
        fix = p.get("fix")
        if fix:
            out += ["", f"**Fix: {STATUS_TEXT.get(fix['status'], fix['status'])} after {len(fix['rounds'])} round(s)**", ""]
            for r in fix["rounds"]:
                line = f"- Round {r['round']}: {r['defender'].get('summary', '')[:300]}"
                if r["apply_problems"]:
                    line += f" *Could not apply:* {'; '.join(r['apply_problems'])[:300]}"
                if "recheck" in r:
                    rc = r["recheck"]
                    line += (f" **Re-attack:** {'still possible' if rc.get('still_possible') else 'blocked'} "
                             f"({float(rc.get('confidence') or 0):.2f}). {rc.get('reasons', '')[:300]}")
                out.append(line)
            for r in fix["rounds"]:
                for x in r.get("dependencies", []):
                    out.append(f"- Dependency after round {r['round']}: {x['package']} {x['was']} → {x['now']}: "
                               f"{x['advisory']} {'resolved' if x['resolved'] else 'still vulnerable'}")
            if fix["scanner_resolved"]:
                out += ["", "Scanner findings resolved: " + ", ".join(fix["scanner_resolved"])]
            if fix.get("scanner_new"):
                out += ["", "New scanner findings introduced: " + ", ".join(fix["scanner_new"])]
            for diff in fix["diffs"]:
                out += ["", "```diff", diff.rstrip(), "```"]
        comp = p.get("compliance", [])
        if comp:
            out += ["", "**Compliance evidence:**", "",
                    "| Framework | Requirement | Steps | Confidence | Source | Via | Review |",
                    "| --- | --- | --- | --- | --- | --- | --- |"]
            for x in comp:
                steps = ", ".join(map(str, x["steps"]))
                out.append(f"| {x['framework']} | {x['requirement']} {x['section'][:60]} | {steps} "
                           f"| {x['confidence']} | {' + '.join(x['sources'])} | {', '.join(x['via_checkov'][:4])} "
                           f"| {x['review_status']} |")
        else:
            out += ["", "**Compliance evidence:** none (gap: needs our own NIST IR 8477 mapping, see ROADMAP B2)."]
    return "\n".join(out) + "\n"
