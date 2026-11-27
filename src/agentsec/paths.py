"""Project paths."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
SOURCES = DATA / "sources"
KG_DB = DATA / "knowledge.duckdb"
MAPPINGS = ROOT / "mappings"
