import json
from pathlib import Path

import pytest

from agentsec.deps.advisories import Advisory, merge_by_cve
from agentsec.deps.lockfiles import Package, find_packages
from agentsec.deps.policy import decide
from agentsec.deps.reachability import Reachability, advisory_symbols, analyse

VULNAPP = Path(__file__).resolve().parents[1] / "testbeds" / "vulnapp"


def test_find_packages_requirements():
    pkgs = {p.name: p.version for p in find_packages(VULNAPP)}
    assert pkgs == {"pyyaml": "5.3.1", "requests": "2.25.0", "jinja2": "2.11.2"}


def test_find_packages_prefers_lockfiles(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==1.0\n")
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "Flask"\nversion = "2.0.1"\n')
    (tmp_path / "Pipfile.lock").write_text(json.dumps({"default": {"urllib3": {"version": "==1.26.4"}}}))
    assert {(p.name, p.version) for p in find_packages(tmp_path)} == {("flask", "2.0.1"), ("urllib3", "1.26.4")}


def test_merge_by_cve_prefers_ghsa_and_unions_fixes():
    pkg = Package("requests", "2.25.0", "requirements.txt")
    affected = lambda fixed: [{"package": {"ecosystem": "PyPI", "name": "requests"},  # noqa: E731
                               "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]},
                                          {"type": "GIT", "events": [{"fixed": "74ea7cf"}]}]}]
    vulns = [
        {"id": "PYSEC-2023-74", "aliases": ["CVE-2023-32681"], "summary": "", "affected": affected("2.31.0")},
        {"id": "GHSA-j8r2-6x86-q33q", "aliases": ["CVE-2023-32681"], "summary": "Proxy-Authorization leak",
         "affected": affected("2.31.0"), "database_specific": {"cwe_ids": ["CWE-200"]}},
    ]
    [adv] = merge_by_cve(pkg, vulns)
    assert adv.key == "CVE-2023-32681"
    assert adv.ids == ["GHSA-j8r2-6x86-q33q", "PYSEC-2023-74"]
    assert adv.summary == "Proxy-Authorization leak" and adv.fixed_versions == ["2.31.0"] and adv.cwes == ["CWE-200"]


def test_advisory_symbols_skip_generic_names():
    syms = advisory_symbols("Using `yaml.load()` with FullLoader allows code execution; call requests.get", "pyyaml")
    assert {"load", "FullLoader"} <= syms and "get" not in syms


def test_reachability_on_vulnapp():
    assert analyse(VULNAPP, "pyyaml", {"FullLoader"}).status == "symbol_used"
    hit = analyse(VULNAPP, "pyyaml", {"FullLoader"}).symbol_hits[0]
    assert (hit.file, hit.line) == ("app/config.py", 7)
    assert analyse(VULNAPP, "requests", {"trust_env"}).status == "imported"
    assert analyse(VULNAPP, "jinja2", {"xmlattr"}).status == "not_imported"


def _adv(fixed, kev=False, epss=0.0):
    return Advisory("CVE-1", "pkg", "1.0", ["GHSA-x"], ["CVE-1"], "", "", fixed, in_kev=kev, epss=epss)


@pytest.mark.parametrize("status,fixed,kev,action,prio", [
    ("not_imported", ["1.1"], True, "document", "low"),
    ("imported", ["1.1"], True, "patch", "critical"),
    ("symbol_used", ["1.1"], False, "patch", "high"),
    ("imported", [], False, "isolate", "medium"),
    ("imported", ["0.9"], False, "isolate", "medium"),  # only older fixes: no upgrade path
])
def test_policy(status, fixed, kev, action, prio):
    d = decide(_adv(fixed, kev), Reachability(status))
    assert (d.action, d.priority) == (action, prio)
    assert d.requires_human_approval == (action != "document")


@pytest.mark.network
def test_vulnapp_end_to_end(kg):
    from agentsec.deps.advisories import collect

    advs = {a.key: a for a in collect(find_packages(VULNAPP), kg=kg)}
    assert "CVE-2020-14343" in advs and "5.4" in advs["CVE-2020-14343"].fixed_versions
    assert all(a.epss is not None for a in advs.values())
