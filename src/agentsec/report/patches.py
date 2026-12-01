"""Write each fix as a patch file a person can review and apply with git or patch.

Fixes whose re-attack was blocked go to `fixes/`; the others (not blocked after retries, or budget reached) go
to `fixes/unverified/`, so nobody applies them by mistake. Every fix was made on its own copy of the original
code, so two patches that touch the same file may conflict: apply one, then re-run the scan."""

from __future__ import annotations

from pathlib import Path


def patch_text(p: dict, root: str) -> str:
    fix = p["fix"]
    head = [f"Fix for {p['id']}: {p['title']}",
            f"Status: {fix['status']} after {len(fix['rounds'])} round(s) (blocked = re-attack on the fixed code failed)",
            f"Repository: {root}",
            "Apply from the repository folder:  git apply -p1 <this file>   (or: patch -p1 < <this file>)",
            "Review before applying: AI-written change, a human approves every fix.", ""]
    for r in fix["rounds"]:
        if r.get("defender", {}).get("summary"):
            head.append(f"Round {r['round']}: {' '.join(r['defender']['summary'].split())[:500]}")
    # text before the first `--- a/` line is ignored by git apply and patch
    return "\n".join(head) + "\n\n" + "".join(d if d.endswith("\n") else d + "\n" for d in fix["diffs"])


def write_patches(result: dict, out_dir: Path) -> dict[str, str]:
    """Path ID → patch file, relative to out_dir."""
    written = {}
    for p in result["paths"]:
        fix = p.get("fix")
        if not fix or not fix.get("diffs"):
            continue
        rel = Path("fixes") / ("" if fix["status"] == "blocked" else "unverified") / f"{p['id']}.patch"
        target = Path(out_dir) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(patch_text(p, result["root"]))
        written[p["id"]] = str(rel)
    return written
