"""Malware flag, CycloneDX SBOM and patch files."""

import subprocess

from agentsec.agents import team
from agentsec.deps import sbom
from agentsec.deps.advisories import Advisory, merge_by_cve
from agentsec.deps.lockfiles import Package
from agentsec.deps.policy import decide
from agentsec.deps.reachability import Reachability
from agentsec.report.evidence import render
from agentsec.report.patches import write_patches


def test_mal_record_is_malware_and_removed_even_if_not_imported():
    pkg = Package("0requests", "0.0.1", "requirements.txt")
    [adv] = merge_by_cve(pkg, [{"id": "MAL-2026-15859", "summary": "Malicious code in 0requests (PyPI)",
                                 "affected": [{"package": {"ecosystem": "PyPI", "name": "0requests"},
                                               "versions": ["0.0.1"]}]}])
    assert adv.malicious and adv.key == "MAL-2026-15859" and adv.fixed_versions == []
    d = decide(adv, Reachability("not_imported"))
    assert (d.action, d.priority, d.requires_human_approval) == ("remove", "critical", True)
    normal = Advisory("CVE-1", "pkg", "1.0", ["GHSA-x"], ["CVE-1"], "", "", ["1.1"])
    assert not normal.malicious and decide(normal, Reachability("not_imported")).action == "document"


def _finding(**kw):
    base = {"resource": "aws_lambda_function.f", "source": "app", "package": "pyyaml", "version": "5.3.1",
            "advisory": "CVE-2020-14343", "cves": ["CVE-2020-14343"], "summary": "RCE", "fixed_versions": ["5.4"],
            "in_kev": False, "epss": 0.0123, "malicious": False, "reachability": "symbol_used", "hits": [],
            "imports": [], "decision": {"action": "patch", "priority": "high", "reason": "r", "upgrade_to": "5.4"},
            "flagged_at": "2026-11-28T00:00:00+00:00"}
    return {**base, **kw}


def test_malware_agents_see_it_and_removal_resolves(tmp_path):
    mal = _finding(package="0requests", version="0.0.1", advisory="MAL-1", cves=[], fixed_versions=[],
                   malicious=True, reachability="not_imported", decision={"action": "remove", "priority": "critical",
                                                                           "reason": "r", "upgrade_to": None})
    assert team._matters(mal) and not team._matters(_finding(reachability="not_imported"))
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "requirements.txt").write_text("0requests==0.0.1\n")
    assert team.dependency_status(tmp_path, [mal])[0]["resolved"] is False
    (tmp_path / "app" / "requirements.txt").write_text("requests==2.32.0\n")
    assert team.dependency_status(tmp_path, [mal])[0]["resolved"] is True


def test_report_warns_about_malware():
    result = {"root": "r", "created_at": "t", "model": "m", "resources": 1, "findings": 0, "paths": [],
              "dependencies": [_finding(package="0requests", advisory="MAL-1", malicious=True,
                                        decision={"action": "remove", "priority": "critical", "reason": "r",
                                                  "upgrade_to": None})],
              "cost": {"input_tokens": 1, "output_tokens": 1, "entries": []}}
    text = render(result)
    assert "Known malware found" in text and "⚠ known malware" in text and "critical: remove" in text


def test_sbom_components_and_vulnerabilities(tmp_path):
    (tmp_path / "requirements.txt").write_text("PyYAML==5.3.1\nrequests==2.31.0\n")
    doc = sbom.build(tmp_path, [_finding(), _finding(advisory="GHSA-z", reachability="not_imported", cves=[])],
                     name="finapp")
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    assert [c["purl"] for c in doc["components"]] == ["pkg:pypi/pyyaml@5.3.1", "pkg:pypi/requests@2.31.0"]
    assert doc["dependencies"][0]["ref"] == "app:finapp" and len(doc["dependencies"][0]["dependsOn"]) == 2
    v1, v2 = doc["vulnerabilities"]
    assert v1["affects"] == [{"ref": "pkg:pypi/pyyaml@5.3.1"}] and v1["analysis"]["state"] == "in_triage"
    assert v1["analysis"]["response"] == ["update"] and v1["recommendation"] == "Fixed in: 5.4"
    assert {"name": "agentsec:epss", "value": "0.01230"} in v1["properties"]
    assert v2["analysis"] == {"state": "not_affected", "justification": "code_not_reachable", "detail": "r"}
    # a finding for a package that is not in the inventory is not attached to a wrong component
    assert "vulnerabilities" not in sbom.build(tmp_path, [_finding(package="flask")])


def test_unified_diff_without_final_newline_applies(tmp_path):
    (tmp_path / "main.tf").write_text("a = 1\nb = 2")  # no final newline
    patch = team.unified_diff("a = 1\nb = 2", "a = 1\nb = 3", "main.tf")
    assert "\\ No newline at end of file" in patch
    (tmp_path / "fix.patch").write_text(patch)
    subprocess.run(["git", "apply", "-p1", "fix.patch"], cwd=tmp_path, check=True)
    assert (tmp_path / "main.tf").read_text() == "a = 1\nb = 3"


def test_patches_split_blocked_and_unverified(tmp_path):
    diff = team.unified_diff("x = 1\n", "x = 2\n", "main.tf")

    def path(pid, status):
        return {"id": pid, "title": "t", "fix": {"status": status, "diffs": [diff],
                                                  "rounds": [{"round": 1, "defender": {"summary": "s"}}]}}
    result = {"root": "repo", "paths": [path("AP-01", "blocked"), path("AP-02", "needs_human"),
                                        {"id": "AP-03", "title": "t"}]}
    written = write_patches(result, tmp_path)
    assert written == {"AP-01": "fixes/AP-01.patch", "AP-02": "fixes/unverified/AP-02.patch"}
    (tmp_path / "main.tf").write_text("x = 1\n")
    subprocess.run(["git", "apply", "-p1", "fixes/AP-01.patch"], cwd=tmp_path, check=True)
    assert (tmp_path / "main.tf").read_text() == "x = 2\n"
