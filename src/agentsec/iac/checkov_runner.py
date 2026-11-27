"""Run Checkov on a Terraform folder and normalise its findings."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class Finding:
    check_id: str
    check_name: str
    resource: str  # Terraform address, e.g. aws_s3_bucket.data
    file: str  # relative to the scanned root
    start_line: int
    end_line: int
    guideline: str | None

    def to_dict(self) -> dict:
        return asdict(self)


def checkov_available() -> bool:
    return shutil.which("checkov") is not None


def parse_checkov_json(raw: str | dict | list) -> list[Finding]:
    data = json.loads(raw) if isinstance(raw, str) else raw
    reports = data if isinstance(data, list) else [data]
    findings = []
    for rep in reports:
        if rep.get("check_type") not in (None, "terraform"):
            continue
        for f in rep.get("results", {}).get("failed_checks", []):
            start, end = (f.get("file_line_range") or [0, 0])[:2]
            findings.append(Finding(
                check_id=f["check_id"], check_name=f.get("check_name", ""), resource=f.get("resource", ""),
                file=(f.get("file_path") or "").lstrip("/"), start_line=start, end_line=end,
                guideline=f.get("guideline"),
            ))
    return findings


def run_checkov(root: Path, timeout: int = 600) -> list[Finding]:
    if not checkov_available():
        raise RuntimeError("checkov not found. Install it with `uv tool install checkov`.")
    proc = subprocess.run(
        ["checkov", "-d", str(root), "--framework", "terraform", "-o", "json", "--quiet", "--compact",
         "--skip-download"],
        capture_output=True, text=True, timeout=timeout,
    )
    # Checkov exits 1 when checks fail; that's expected.
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise RuntimeError(f"checkov failed ({proc.returncode}): {proc.stderr[-2000:]}")
    return parse_checkov_json(proc.stdout)
