"""Approximate reachability for Python: is the vulnerable package imported, and are the symbols
named in the advisory used? Static analysis with `ast`; dynamic calls can be missed, so results are
evidence for the agent, never a proof."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

# Import names that differ from the PyPI distribution name.
IMPORT_NAMES = {
    "pyyaml": ["yaml"], "pillow": ["PIL"], "beautifulsoup4": ["bs4"], "python-dateutil": ["dateutil"],
    "scikit-learn": ["sklearn"], "opencv-python": ["cv2"], "pyjwt": ["jwt"], "pycryptodome": ["Crypto"],
    "protobuf": ["google.protobuf"], "python-multipart": ["multipart"], "msgpack-python": ["msgpack"],
}

_CODE_SPAN = re.compile(r"`([A-Za-z_][\w.]*)(?:\(\))?`")
_DOTTED = re.compile(r"\b([a-z_][\w]*\.[A-Za-z_][\w]*(?:\.[A-Za-z_]\w*)*)\(?")
_CAMEL = re.compile(r"\b([A-Z][a-z]+(?:[A-Z][a-z]+)+)\b")


def import_names(package: str) -> list[str]:
    return IMPORT_NAMES.get(package, [package.replace("-", "_")])


def advisory_symbols(text: str, package: str) -> set[str]:
    """Symbols an advisory points at: `code spans`, dotted calls (yaml.load) and CamelCase names (FullLoader)."""
    roots = {n.split(".")[0] for n in import_names(package)}
    syms = set()
    for m in _CODE_SPAN.finditer(text):
        syms.add(m.group(1).split(".")[-1])
    for m in _DOTTED.finditer(text):
        parts = m.group(1).split(".")
        if parts[0] in roots:
            syms.add(parts[-1])
    syms |= {m.group(1) for m in _CAMEL.finditer(text)}
    # Names too generic to count as evidence of reaching the vulnerable code.
    noise = {"Python", "GitHub", "PyPI", "Jinja", "JavaScript", "PyYAML", "HttpOnly", "LoadError",
             "True", "False", "None", "get", "post", "put", "patch", "delete", "head", "request", "open",
             "read", "write", "run", "json", "data", "self", "init", "main", "html", "http", "https"}
    return {s for s in syms if s not in noise and len(s) > 2}


@dataclass
class Usage:
    file: str
    line: int
    code: str


@dataclass
class Reachability:
    status: str  # not_imported | imported | symbol_used
    imports: list[Usage] = field(default_factory=list)
    symbol_hits: list[Usage] = field(default_factory=list)
    symbols_checked: list[str] = field(default_factory=list)


def _py_files(root: Path):
    for p in sorted(Path(root).rglob("*.py")):
        if not {".venv", "venv", "site-packages", "node_modules", ".git"} & set(p.parts):
            yield p


def analyse(root: Path, package: str, symbols: set[str]) -> Reachability:
    roots = set(import_names(package))
    imports, hits = [], []
    for path in _py_files(root):
        src = path.read_text(errors="replace")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        lines = src.splitlines()
        rel = str(path.relative_to(root))
        aliases: set[str] = set()
        imported_syms: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if any(a.name == r or a.name.startswith(r + ".") for r in roots):
                        imports.append(Usage(rel, node.lineno, lines[node.lineno - 1].strip()))
                        aliases.add(a.asname or a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                if any(node.module == r or node.module.startswith(r + ".") for r in roots):
                    imports.append(Usage(rel, node.lineno, lines[node.lineno - 1].strip()))
                    for a in node.names:
                        imported_syms.add(a.asname or a.name)
                        if a.name in symbols:
                            hits.append(Usage(rel, node.lineno, lines[node.lineno - 1].strip()))
        if not (aliases or imported_syms):
            continue
        for node in ast.walk(tree):
            name = None
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases:
                name = node.attr
            elif isinstance(node, ast.Name) and node.id in imported_syms:
                name = node.id
            if name and name in symbols:
                hits.append(Usage(rel, node.lineno, lines[node.lineno - 1].strip()))
    uniq = {(h.file, h.line): h for h in hits}
    status = "symbol_used" if uniq else "imported" if imports else "not_imported"
    return Reachability(status, imports, sorted(uniq.values(), key=lambda u: (u.file, u.line)), sorted(symbols))
