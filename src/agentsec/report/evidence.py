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
           *(["> **Known malware found.** A package below is in the OpenSSF malicious-packages list. It runs when it "
              "is installed, so remove it, rotate secrets on every machine that installed it, and check build "
              "history.", ""] if any(d.get("malicious") for d in deps) else []),
           "Vulnerable libraries in code that a cloud resource runs. `flagged` is when this run found it; with the "
           "date a fix is merged, it shows whether the PCI DSS 6.3.3 patch deadline was met.", "",
           "| Resource | Package | Advisory | Reachability | KEV | EPSS | Decision | Flagged |",
           "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for d in deps:
        where = d["hits"][0] if d["hits"] else (d["imports"][0] if d["imports"] else "-")
        dec = d["decision"]
        action = dec["action"] + (f" → {dec['upgrade_to']}" if dec.get("upgrade_to") else "")
        epss = f"{d['epss']:.3f}" if d["epss"] is not None else "-"
        mal = " **⚠ known malware**" if d.get("malicious") else ""
        out.append(f"| `{d['resource']}` | {d['package']} {d['version']}{mal} | {d['advisory']} | {d['reachability']} "
                   f"({where}) | {'yes' if d['in_kev'] else 'no'} | {epss} | {dec['priority']}: {action} "
                   f"| {d['flagged_at'][:10]} |")
    return out + [""]


CONF_RANK = {"high": 3, "medium": 2, "low": 1}


def _confirmed(paths: list[dict]) -> list[dict]:
    return [p for p in paths if p.get("skeptic", {}).get("verdict") == "confirmed"]


def _covered_by(paths: list[dict]) -> dict[str, str]:
    """Path ID → the confirmed chain that contains it (a chain is the fuller route; its pieces are parts of it)."""
    out = {}
    for p in _confirmed(paths):
        if str(p.get("found_by", "")).startswith("chain:"):
            for pid in p["found_by"].removeprefix("chain:").split("+"):
                out.setdefault(pid, p["id"])
    return out


def _routes(paths: list[dict]) -> list[dict]:
    """Distinct confirmed attack routes: confirmed paths that are not a piece of a confirmed chain."""
    covered = _covered_by(paths)
    return [p for p in _confirmed(paths) if p["id"] not in covered]


def _fixed(p: dict, by_id: dict[str, dict]) -> tuple[bool, str]:
    """Is this confirmed path closed, and how: its own fix, or the fix of the chain that contains it."""
    if (p.get("fix") or {}).get("status") == "blocked":
        return True, "fixed"
    chain = _covered_by(list(by_id.values())).get(p["id"])
    if chain and (by_id[chain].get("fix") or {}).get("status") == "blocked":
        return True, f"fixed via {chain}"
    return False, "open"


def _resolved(paths: list[dict]) -> set[tuple[str, str]]:
    """(check or CVE, resource) pairs that a fix which held (re-attack blocked) removed."""
    out = set()
    for p in paths:
        fix = p.get("fix") or {}
        if fix.get("status") != "blocked":
            continue
        for item in fix.get("scanner_resolved", []):
            check, _, res = item.partition(" on ")
            out.add((check, res))
        cves = {x["advisory"] for r in fix.get("rounds", []) for x in r.get("dependencies") or [] if x.get("resolved")}
        out |= {(c, s["resource"]) for s in p.get("steps", []) for c in s.get("compliance", {}).get("verified_checks", [])
                if c in cves}
    return out


def _noise_section(result: dict) -> list[str]:
    """How many scanner warnings turned out to sit on a confirmed attack route."""
    paths = result["paths"]
    conf = _confirmed(paths)
    routes = _routes(paths)
    cited = {(c, s["resource"]) for p in conf for s in p.get("steps", [])
             for c in s.get("compliance", {}).get("verified_checks", [])}
    route_res = {s["resource"] for p in conf for s in p.get("steps", [])}
    total = result.get("findings", 0)
    out = ["## At a glance", "",
           f"- The scanner raised **{total} warnings** on {result['resources']} resources.",
           f"- The agents confirmed **{len(routes)} distinct attack route(s)** "
           f"({len(conf)} confirmed paths before joining pieces into routes), "
           f"touching {len(route_res)} resources.",
           f"- **{len(cited)} of the {total} warnings** sit on a confirmed route: fix these first."]
    if total:
        out.append(f"- That is {100 * len(cited) / total:.0f}% of the warnings. The other {total - len(cited)} were "
                   "not part of any route the agents could confirm. They are lower priority, not harmless: "
                   "they can still matter for compliance or for routes this code-only run did not find.")
    by_id = {p["id"]: p for p in paths}
    fixed = sum(_fixed(p, by_id)[0] for p in routes)
    gone = len(cited & _resolved(paths))
    out += [f"- Routes closed in this run (re-attack blocked): **{fixed} of {len(routes)}**. "
            f"Warnings on those routes removed by the fixes: {gone} of {len(cited)}. A route is closed once one "
            "link in it is broken, so the remaining warnings still need fixing.", ""]
    return out


def _mm(text: str, n: int = 60) -> str:
    """Text safe inside a quoted Mermaid label."""
    text = " ".join(str(text).split())
    text = text if len(text) <= n else text[: n - 1] + "…"
    return text.replace('"', "#quot;").replace("<", "#lt;").replace(">", "#gt;")


def _diagram(p: dict, by_id: dict[str, dict], resolved: set[tuple[str, str]]) -> list[str]:
    """Mermaid flowchart of one route: entry point → each step (resource + technique) → impact."""
    fixed, how = _fixed(p, by_id)
    steps = sorted(p.get("steps", []), key=lambda s: s.get("order", 0))
    out = ["```mermaid", "flowchart LR", f'    E(["Entry: {_mm(p.get("entry_point", "?"), 50)}"])']
    prev = "E"
    for i, s in enumerate(steps, 1):
        out.append(f'    S{i}["Step {i}: {_mm(s["resource"], 50)}<br/>{_mm(s.get("technique_id", ""), 12)}: '
                   f'{_mm(s.get("action", ""), 55)}"]')
        out.append(f"    {prev} --> S{i}")
        prev = f"S{i}"
    out += [f'    I(["Impact: {_mm(p.get("impact", "?"), 60)}"])', f"    {prev} --> I",
            "    classDef impact fill:#fde2e1,stroke:#c0392b",
            "    classDef entry fill:#fff4d6,stroke:#b7791f",
            "    class I impact", "    class E entry"]
    changed = [f"S{i}" for i, s in enumerate(steps, 1)
               if any((c, s["resource"]) in resolved for c in s.get("compliance", {}).get("verified_checks", []))]
    if changed:
        out += ["    classDef fixed fill:#e3f4e8,stroke:#2f855a", f"    class {','.join(changed)} fixed"]
    out.append("```")
    if fixed:
        legend = f"*{how.capitalize()}: the re-attack was blocked. Green steps had their weakness removed by the fix.*"
    else:
        legend = "*Open: no fix held in this run.*"
    return out + ["", legend]


def _routes_section(paths: list[dict]) -> list[str]:
    routes = _routes(paths)
    if not routes:
        return []
    by_id = {p["id"]: p for p in paths}
    resolved = _resolved(paths)
    out = ["## Attack routes", "",
           "Each confirmed route from entry point to impact. Pieces that the agents joined into a longer route are "
           "shown only as part of that route.", ""]
    for p in routes:
        out += [f"### {p['id']}: {p['title']}", "", *_diagram(p, by_id, resolved), ""]
    return out


def _req_key(fw: str, req: str) -> list:
    return [fw, *[int(t) if t.isdigit() else t for t in req.removeprefix("DORA-Art").replace("A", "99.").split(".")]]


def _auditor_section(paths: list[dict]) -> list[str]:
    """Confirmed findings grouped by requirement: what an auditor asks for ("show me everything about 7.2.1").

    Status is about the weakness, not the route: a blocked route can still leave a requirement's weakness in
    the code (e.g. the route is closed by a library upgrade, but the bucket still has no access logging)."""
    by_id = {p["id"]: p for p in paths}
    covered = _covered_by(paths)
    resolved = _resolved(paths)
    rows: dict[tuple[str, str], dict] = {}
    for p in _confirmed(paths):
        steps = {s.get("order"): s for s in p.get("steps", [])}
        blocked = _fixed(p, by_id)[0]
        for x in p.get("compliance", []):
            r = rows.setdefault((x["framework"], x["requirement"]), {
                "section": x.get("section", ""), "routes": set(), "weak": set(), "blocked": True,
                "confidence": "low", "reviewed": True})
            r["routes"].add(covered.get(p["id"], p["id"]))
            r["blocked"] &= blocked
            for n in x.get("steps", []):
                st = steps.get(n)
                if st:
                    r["weak"] |= {(c, st["resource"]) for c in x.get("via_checkov", [])
                                  if c in st.get("compliance", {}).get("verified_checks", [])}
            if CONF_RANK.get(x.get("confidence"), 0) > CONF_RANK[r["confidence"]]:
                r["confidence"] = x["confidence"]
            r["reviewed"] &= x.get("review_status") == "reviewed"
    if not rows:
        return []
    out = ["## For auditors: findings by requirement", "",
           "Every requirement touched by a confirmed attack route: the weaknesses (scanner check on a resource) "
           "behind it and whether they are gone. `fixed` means every weakness was removed by a fix whose re-attack "
           "was blocked. `route blocked, weakness open` means the attack route is closed elsewhere but this "
           "weakness is still in the code. **Review** stays `draft` until a person has checked the link: a draft "
           "link is a pointer for the auditor, not evidence yet.", "",
           "| Framework | Requirement | Status | Weaknesses (check on resource) | Routes | Confidence | Review |",
           "| --- | --- | --- | --- | --- | --- | --- |"]
    for (fw, req), r in sorted(rows.items(), key=lambda kv: _req_key(*kv[0])):
        weak = sorted(r["weak"])
        gone = [w for w in weak if w in resolved]
        if weak and len(gone) == len(weak):
            status = "fixed"
        elif gone:
            status = f"partly fixed ({len(gone)} of {len(weak)})"
        elif r["blocked"]:
            status = "route blocked, weakness open"
        else:
            status = "open"
        shown = [f"{c} on `{res}`" + (" ✓" if (c, res) in resolved else "") for c, res in weak[:4]]
        weak_txt = ", ".join(shown) + (f" (+{len(weak) - 4} more)" if len(weak) > 4 else "")
        section = r["section"].removeprefix(f"{req}:").strip()
        out.append(f"| {fw} | {req} {section[:50]} | {status} | {weak_txt or '-'} | {', '.join(sorted(r['routes']))} "
                   f"| {r['confidence']} | {'reviewed' if r['reviewed'] else 'draft'} |")
    return out + ["", "✓ = removed by a fix in this run.", ""]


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
        *([f"- Software inventory (SBOM, PCI DSS 6.3.2): [`{result['sbom']}`]({result['sbom']}), CycloneDX 1.6"]
          if result.get("sbom") else []),
        f"- Tokens: {c['input_tokens']:,} in / {c['output_tokens']:,} out over {len(c['entries'])} model calls"
        + (f" (budget {c['token_budget']:,}{', reached' if c.get('budget_reached') else ''})"
           if c.get("token_budget") else ""),
        "",
        "> Code-only analysis: paths are verified against the code by a sceptic agent and scanners, not exploited "
        "on live infrastructure. Compliance links come only from scanner checks the attacker cited for a step AND "
        "that really fail on that resource. They are evidence with a source and confidence, not certification. "
        "Crosswalk entries marked `draft` still need human review.",
        "",
        *_noise_section(result),
        *_routes_section(paths),
        *_auditor_section(paths),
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
            patch = (result.get("patches") or {}).get(p["id"])
            if patch:
                out += [f"Patch file: [`{patch}`]({patch}). Review it, then apply it from the repository folder "
                        "with `git apply -p1`.", ""]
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
