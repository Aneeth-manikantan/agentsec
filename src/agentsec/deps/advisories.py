"""Vulnerability advisories for packages: OSV for the advisories, CISA KEV and EPSS for priority."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx
from packaging.version import InvalidVersion, Version

from agentsec.deps.lockfiles import Package

OSV = "https://api.osv.dev/v1"
EPSS = "https://api.first.org/data/v1/epss"


@dataclass
class Advisory:
    key: str  # CVE if known, else the advisory ID
    package: str
    version: str
    ids: list[str]  # all advisory IDs merged into this one (GHSA, PYSEC, ...)
    cves: list[str]
    summary: str
    details: str
    fixed_versions: list[str]
    cwes: list[str] = field(default_factory=list)
    in_kev: bool = False
    epss: float | None = None
    epss_percentile: float | None = None
    malicious: bool = False  # OSV MAL- record (OpenSSF malicious-packages): the package itself is malware


def is_malicious(ids: list[str]) -> bool:
    return any(i.startswith("MAL-") for i in ids)


def _fixed_versions(vuln: dict, package: str) -> list[str]:
    fixed = set()
    for aff in vuln.get("affected", []):
        if aff.get("package", {}).get("ecosystem") != "PyPI":
            continue
        if re.sub(r"[-_.]+", "-", aff["package"].get("name", "")).lower() != package:
            continue
        for r in aff.get("ranges", []):
            if r.get("type") != "ECOSYSTEM":  # GIT ranges hold commit hashes, not versions
                continue
            for e in r.get("events", []):
                if "fixed" in e:
                    fixed.add(e["fixed"])
    return sorted(fixed, key=_version_key)


def _version_key(v: str):
    """Sortable PEP 440 key; unparsable versions sort first."""
    try:
        return (1, Version(v))
    except InvalidVersion:
        return (0, Version("0"))


def merge_by_cve(package: Package, vulns: list[dict]) -> list[Advisory]:
    """Several advisory IDs (GHSA, PYSEC, ...) often describe one CVE. Merge them, preferring GHSA text."""
    groups: dict[str, list[dict]] = {}
    for v in vulns:
        cves = sorted({a for a in v.get("aliases", []) + [v["id"]] if a.startswith("CVE-")})
        key = cves[0] if cves else v["id"]
        groups.setdefault(key, []).append(v)
    out = []
    for key, vs in sorted(groups.items()):
        primary = next((v for v in vs if v["id"].startswith("GHSA-")), vs[0])
        cves = sorted({a for v in vs for a in v.get("aliases", []) + [v["id"]] if a.startswith("CVE-")})
        cwes = sorted({c for v in vs for c in (v.get("database_specific") or {}).get("cwe_ids", [])})
        fixed = sorted({f for v in vs for f in _fixed_versions(v, package.name)}, key=_version_key)
        ids = sorted(v["id"] for v in vs)
        out.append(Advisory(key, package.name, package.version, ids, cves,
                            primary.get("summary") or "", (primary.get("details") or "")[:4000], fixed, cwes,
                            malicious=is_malicious(ids)))
    return out


def query_osv(packages: list[Package], client: httpx.Client) -> dict[Package, list[dict]]:
    """OSV querybatch returns only IDs; full records are fetched per ID."""
    queries = [{"package": {"ecosystem": "PyPI", "name": p.name}, "version": p.version} for p in packages]
    resp = client.post(f"{OSV}/querybatch", json={"queries": queries})
    resp.raise_for_status()
    results: dict[Package, list[dict]] = {}
    cache: dict[str, dict] = {}
    for pkg, res in zip(packages, resp.json().get("results", []), strict=True):
        vulns = []
        for v in res.get("vulns", []) or []:
            if v["id"] not in cache:
                r = client.get(f"{OSV}/vulns/{v['id']}")
                r.raise_for_status()
                cache[v["id"]] = r.json()
            vulns.append(cache[v["id"]])
        results[pkg] = vulns
    return results


def epss_scores(cves: list[str], client: httpx.Client) -> dict[str, tuple[float, float]]:
    scores: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cves), 50):
        r = client.get(EPSS, params={"cve": ",".join(cves[i:i + 50])})
        r.raise_for_status()
        for row in r.json().get("data", []):
            scores[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
    return scores


def collect(packages: list[Package], kg=None, client: httpx.Client | None = None) -> list[Advisory]:
    own = client is None
    client = client or httpx.Client(timeout=60)
    try:
        advisories = [a for pkg, vulns in query_osv(packages, client).items() for a in merge_by_cve(pkg, vulns)]
        cves = sorted({c for a in advisories for c in a.cves})
        scores = epss_scores(cves, client) if cves else {}
    finally:
        if own:
            client.close()
    for a in advisories:
        best = max((scores[c] for c in a.cves if c in scores), default=None)
        if best:
            a.epss, a.epss_percentile = best
        if kg is not None:
            a.in_kev = any(kg.kev(c) for c in a.cves)
    return advisories
