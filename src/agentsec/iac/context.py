"""Code context around a set of resources: the resources they reference, the resources that reference
them (attachments, provisioners), and files they load (policy JSON via file(), scripts).

Reviewers judged attack paths from the cited lines alone and wrongly rejected correct routes whose key
facts sat in a linked resource or a loaded file (CloudGoat iam_privesc_by_rollback). This gives them
the neighbourhood instead.
"""

from __future__ import annotations

import re
from pathlib import Path

_FILE_FN = re.compile(r'(?:file|templatefile)\(\s*"([^"]+)"')
_REL_PATH = re.compile(r'(?<![\w/.-])((?:\./)?[\w.-]+(?:/[\w.-]+)*\.(?:json|tpl|tmpl|sh|ps1|py|yaml|yml))\b')
_INTERP = re.compile(r"\$\{path\.(?:module|root)\}/")


def block_text(root: Path, r) -> str:
    lines = (Path(root) / r.file).read_text(errors="replace").splitlines()
    return "\n".join(lines[r.start_line - 1: r.end_line])


def reference_graph(root: Path, inventory) -> dict[str, set[str]]:
    """address → addresses its block mentions (Terraform references like aws_iam_policy.p.arn)."""
    names = {r.checkov_address: r for r in inventory}
    pattern = re.compile(r"\b(?:data\.)?(" + "|".join(re.escape(a) for a in sorted(names, key=len, reverse=True))
                         + r")\b") if names else None
    graph: dict[str, set[str]] = {a: set() for a in names}
    for r in inventory:
        text = block_text(root, r)
        if pattern is None:
            continue
        for m in pattern.finditer(text):
            if m.group(1) != r.checkov_address:
                graph[r.checkov_address].add(m.group(1))
    return graph


def neighbours(graph: dict[str, set[str]], addresses: set[str]) -> set[str]:
    """One hop in both directions."""
    out = set()
    for a in addresses:
        out |= graph.get(a, set())
        out |= {b for b, refs in graph.items() if a in refs}
    return out - addresses


def loaded_files(root: Path, text: str) -> list[str]:
    """Repository files a block loads or names (file("policies/v1.json"), CLI commands with policies/v3.json)."""
    root = Path(root).resolve()
    found = []
    plain = _INTERP.sub("", text).replace("file://", " ")  # CLI arguments like --policy-document file://x.json
    for cand in _FILE_FN.findall(text) + _REL_PATH.findall(plain):
        cand = _INTERP.sub("", cand).removeprefix("./")
        p = (root / cand).resolve()
        if root in p.parents and p.is_file() and cand not in found:
            found.append(cand)
    return found


def context_for(root: Path, inventory, addresses: set[str], max_chars: int = 20000) -> str:
    """Cited resources in full, their one-hop neighbours, and every file those blocks load."""
    root = Path(root)
    by_addr = {r.checkov_address: r for r in inventory}
    addresses = {a.removeprefix("data.") for a in addresses if a.removeprefix("data.") in by_addr}
    graph = reference_graph(root, inventory)
    linked = neighbours(graph, addresses)
    parts, files = [], []
    for title, group in (("Cited resources (full blocks)", sorted(addresses)),
                         ("Linked resources (they reference, or are referenced by, the cited ones)", sorted(linked))):
        if not group:
            continue
        parts.append(f"## {title}")
        for a in group:
            r = by_addr[a]
            text = block_text(root, r)
            parts.append(f"# {a}  ({r.file}:{r.start_line}-{r.end_line})\n{text}")
            files += [f for f in loaded_files(root, text) if f not in files]
    if files:
        parts.append("## Files loaded or named by these resources")
        for f in files:
            parts.append(f"# {f}\n{(root / f).read_text(errors='replace')[:3000]}")
    out = "\n\n".join(parts)
    return out if len(out) <= max_chars else out[:max_chars] + "\n... (truncated)"
