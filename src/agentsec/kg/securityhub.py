"""AWS Security Hub (CSPM) controls and their PCI DSS v4.0.1 / CRI Profile requirements.

Source: the Security Hub user guide in Markdown. `pci-standard.md` lists the controls in the PCI DSS
v4.0.1 standard; each per-service page (`s3-controls.md`, ...) gives every control's "Related
requirements" line. This is the second independent check → PCI DSS mapping, next to Prowler.
"""

from __future__ import annotations

import re
from pathlib import Path

import httpx

DOCS = "https://docs.aws.amazon.com/securityhub/latest/userguide"

_LINK = re.compile(r"\[\[([A-Za-z0-9]+\.\d+)\][^\]]*\]\(([a-z0-9-]+-controls\.md)#")
_HEAD = re.compile(r"^## \[([A-Za-z0-9]+\.\d+)\] (.+)$", re.MULTILINE)
_PCI4 = re.compile(r"PCI DSS v4\.0\.1/([0-9A-Z][0-9A-Z.]*)")
_CRI = re.compile(r"CRI Profile v[0-9.]+/([A-Z]{2}\.[A-Z]{2}-\d{2}(?:\.\d{2})?)")


def pci4_controls(pci_standard_md: str) -> dict[str, str]:
    """Controls in the PCI DSS v4.0.1 standard → the page that documents them."""
    section = pci_standard_md.split("Controls that apply to PCI DSS v4.0.1", 1)[-1]
    return {cid: page for cid, page in _LINK.findall(section)}


def parse_controls(page_md: str) -> list[dict]:
    """Every control on a service page with its title and PCI DSS v4.0.1 / CRI Profile requirements."""
    out = []
    heads = list(_HEAD.finditer(page_md))
    for i, h in enumerate(heads):
        body = page_md[h.end(): heads[i + 1].start() if i + 1 < len(heads) else len(page_md)]
        rel = next((ln for ln in body.splitlines() if ln.startswith("**Related requirements:**")), "")
        out.append({
            "control_id": h.group(1),
            "title": h.group(2).replace("\\*", "*").strip(),
            "pci": sorted(set(m.rstrip(".") for m in _PCI4.findall(rel))),
            "cri": sorted(set(_CRI.findall(rel))),
        })
    return out


def fetch(dest: Path, client: httpx.Client, log=print) -> int:
    dest.mkdir(parents=True, exist_ok=True)
    std = client.get(f"{DOCS}/pci-standard.md")
    std.raise_for_status()
    (dest / "pci-standard.md").write_text(std.text)
    pages = sorted(set(pci4_controls(std.text).values()))
    for page in pages:
        r = client.get(f"{DOCS}/{page}")
        r.raise_for_status()
        (dest / page).write_text(r.text)
    log(f"  securityhub    {len(pages)} pages")
    return len(pages)


def load(src: Path) -> tuple[list[tuple], list[tuple]]:
    """Rows for securityhub_control(control_id, title, in_pci4) and
    securityhub_requirement(control_id, framework, requirement_id)."""
    in_pci4 = pci4_controls((src / "pci-standard.md").read_text())
    controls, reqs = [], []
    for page in sorted(src.glob("*-controls.md")):
        for c in parse_controls(page.read_text()):
            controls.append((c["control_id"], c["title"], c["control_id"] in in_pci4))
            if c["control_id"] in in_pci4:
                reqs += [(c["control_id"], "PCI", r) for r in c["pci"]]
            reqs += [(c["control_id"], "CRI", r) for r in c["cri"]]
    return controls, reqs
