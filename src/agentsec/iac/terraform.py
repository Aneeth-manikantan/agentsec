"""Read Terraform into a resource inventory with file and line numbers.

python-hcl2 parses the attributes; a small brace scanner finds where each block starts and ends,
because agents must cite exact file:line for every attack step.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import hcl2
from hcl2.utils import SerializationOptions

# Labels may be quoted or bare: `resource "aws_s3_bucket" "x" {` and `resource aws_s3_bucket "x" {` are both valid.
_BLOCK = re.compile(r'^[ \t]*(resource|data)\s+"?([\w-]+)"?\s+"?([\w-]+)"?\s*\{', re.MULTILINE)


@dataclass
class TfResource:
    kind: str  # resource | data
    type: str
    name: str
    file: str  # relative to the scanned root
    start_line: int
    end_line: int
    attributes: dict = field(default_factory=dict)

    @property
    def address(self) -> str:
        prefix = "data." if self.kind == "data" else ""
        return f"{prefix}{self.type}.{self.name}"

    @property
    def checkov_address(self) -> str:
        """Checkov reports data sources without the `data.` prefix."""
        return f"{self.type}.{self.name}"


def _block_ranges(text: str) -> dict[tuple[str, str, str], tuple[int, int]]:
    """Map (kind, type, name) → (start_line, end_line) by matching braces, ignoring braces in strings."""
    ranges = {}
    for m in _BLOCK.finditer(text):
        depth, i, in_str = 0, m.end() - 1, False
        while i < len(text):
            ch = text[i]
            if ch == '"' and text[i - 1] != "\\":
                in_str = not in_str
            elif not in_str:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
            i += 1
        start = text.count("\n", 0, m.start()) + 1
        end = text.count("\n", 0, i) + 1
        ranges[(m.group(1), m.group(2), m.group(3))] = (start, end)
    return ranges


def _strip_meta(value):
    if isinstance(value, dict):
        return {k: _strip_meta(v) for k, v in value.items() if not k.startswith("__")}
    if isinstance(value, list):
        return [_strip_meta(v) for v in value]
    return value


def load_inventory(root: Path) -> list[TfResource]:
    root = Path(root)
    opts = SerializationOptions(strip_string_quotes=True)
    out: list[TfResource] = []
    for path in sorted(root.rglob("*.tf")):
        if ".terraform" in path.parts:
            continue
        text = path.read_text(errors="replace")
        ranges = _block_ranges(text)
        try:
            with path.open() as f:
                parsed = hcl2.load(f, serialization_options=opts)
        except Exception:  # unparsable file: keep the line ranges, skip attributes
            parsed = {}
        attrs: dict[tuple[str, str, str], dict] = {}
        for kind in ("resource", "data"):
            for block in parsed.get(kind, []):
                for rtype, named in block.items():
                    for rname, body in named.items():
                        attrs[(kind, rtype.strip('"'), rname.strip('"'))] = _strip_meta(body)
        rel = str(path.relative_to(root))
        for (kind, rtype, rname), (start, end) in ranges.items():
            out.append(TfResource(kind, rtype, rname, rel, start, end, attrs.get((kind, rtype, rname), {})))
    return out
