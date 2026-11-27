"""Read pinned Python dependencies from common lockfiles."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Package:
    name: str  # normalised (PEP 503)
    version: str
    source_file: str


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)")


def _requirements(path: Path) -> list[Package]:
    out = []
    for line in path.read_text().splitlines():
        m = _REQ.match(line)
        if m:
            out.append(Package(normalise(m.group(1)), m.group(2), path.name))
    return out


def _toml_lock(path: Path) -> list[Package]:  # poetry.lock and uv.lock share [[package]] name/version
    data = tomllib.loads(path.read_text())
    return [Package(normalise(p["name"]), str(p["version"]), path.name)
            for p in data.get("package", []) if "version" in p and p.get("source", {}).get("virtual") is None]


def _pipfile_lock(path: Path) -> list[Package]:
    data = json.loads(path.read_text())
    out = []
    for section in ("default", "develop"):
        for name, info in data.get(section, {}).items():
            ver = (info.get("version") or "").removeprefix("==")
            if ver:
                out.append(Package(normalise(name), ver, path.name))
    return out


READERS = {"poetry.lock": _toml_lock, "uv.lock": _toml_lock, "Pipfile.lock": _pipfile_lock}


def find_packages(root: Path) -> list[Package]:
    """Prefer real lockfiles; fall back to pinned requirements*.txt."""
    root = Path(root)
    pkgs: dict[tuple[str, str], Package] = {}
    lockfiles = [p for name in READERS for p in root.rglob(name) if ".venv" not in p.parts]
    files = lockfiles or [p for p in root.rglob("requirements*.txt") if ".venv" not in p.parts]
    for path in files:
        reader = READERS.get(path.name, _requirements)
        for pkg in reader(path):
            pkgs.setdefault((pkg.name, pkg.version), pkg)
    return sorted(pkgs.values(), key=lambda p: p.name)
