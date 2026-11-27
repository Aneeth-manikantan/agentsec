"""Identifier helpers: NIST 800-53 control IDs and ATT&CK technique remapping."""

from __future__ import annotations

import re

_CTRL = re.compile(r"^([A-Z]{2})-0*(\d+)(?:\(0*(\d+)\)|-0*(\d+))?(?:-[A-Z0-9-]+)?$")


def norm_control(cid: str | None) -> str | None:
    """Normalise NIST 800-53 control IDs to `AC-2` / `AC-2(1)`.

    Handles the forms used by OSCAL (`ac-2.1`), Mappings Explorer (`AC-02`, `AC-02(01)`)
    and Prowler (`ac_2_1`, `ac_17_b`, `ac_2_3_a`). Sub-item letters are dropped.
    """
    if not cid:
        return None
    s = cid.strip().upper().replace("_", "-").replace(".", "-")
    m = _CTRL.match(s)
    if not m:
        return s
    fam, num, enh1, enh2 = m.groups()
    enh = enh1 or enh2
    return f"{fam}-{num}" + (f"({enh})" if enh else "")


def resolve_technique(tid: str, replaced_by: dict[str, str], max_hops: int = 5) -> str:
    """Follow ATT&CK revoked-by links until reaching a current technique ID."""
    seen = 0
    while tid in replaced_by and seen < max_hops:
        tid = replaced_by[tid]
        seen += 1
    return tid
