import shutil
from pathlib import Path

from agentsec.agents import team
from agentsec.agents.llm import MockClient
from agentsec.deps.linking import summary_for_attackers, workloads
from agentsec.iac.terraform import load_inventory
from agentsec.report.evidence import render

FINAPP = Path(__file__).resolve().parents[1] / "testbeds" / "finapp"


def _dep(action="patch", upgrade="5.4", reach="symbol_used"):
    return {"resource": "aws_lambda_function.statement_api", "source": "app", "package": "pyyaml", "version": "5.3.1",
            "advisory": "CVE-2020-14343", "cves": ["CVE-2020-14343"], "summary": "Improper input validation",
            "fixed_versions": ["5.4"] if upgrade else [], "in_kev": False, "epss": 0.06, "reachability": reach,
            "hits": ["app/handler.py:12"], "imports": ["app/handler.py:5"],
            "decision": {"action": action, "priority": "high", "reason": "r", "upgrade_to": upgrade,
                         "decided_at": "2026-11-28T00:00:00+00:00", "requires_human_approval": True},
            "flagged_at": "2026-11-28T00:00:00+00:00"}


def test_workload_linking_finapp():
    assert workloads(FINAPP, load_inventory(FINAPP)) == [
        {"resource": "aws_lambda_function.statement_api", "source": "app", "via": "data.archive_file.statement_api"}]


def test_summary_only_reachable():
    text = summary_for_attackers([_dep(), {**_dep(), "package": "requests", "reachability": "not_imported"}])
    assert "pyyaml 5.3.1: CVE-2020-14343" in text and "symbol_used at app/handler.py:12" in text
    assert "requests" not in text


def test_requirements_validation():
    assert team._validate_file("requirements.txt", "PyYAML==5.4\n# c\n") is None
    assert "pinned" in team._validate_file("requirements.txt", "PyYAML>=5.4\n")
    assert team._validate_file("main.tf", 'resource "a" "b" {') is not None


def test_dependency_status(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "requirements.txt").write_text("PyYAML==5.4.1\n")
    [s] = team.dependency_status(tmp_path, [_dep()])
    assert (s["was"], s["now"], s["resolved"]) == ("5.3.1", "5.4.1", True)
    (tmp_path / "app" / "requirements.txt").write_text("PyYAML==5.3.1\n")
    assert team.dependency_status(tmp_path, [_dep()])[0]["resolved"] is False


def test_dependency_compliance_depends_on_decision():
    step = {"order": 1, "resource": "aws_lambda_function.statement_api", "evidence_checks": ["CVE-2020-14343",
                                                                                          "CVE-1999-0001"]}

    class M:
        def map_check(self, c):
            return type("x", (), {"links": []})()

    patch = team.step_compliance(dict(step), {}, M(), [_dep("patch")])
    assert {x["requirement"] for x in patch["links"]} == {"6.3.1", "6.3.3", "DORA-Art9"}
    assert patch["verified_checks"] == ["CVE-2020-14343"] and patch["unverified_checks"] == ["CVE-1999-0001"]
    iso = team.step_compliance(dict(step), {}, M(), [_dep("isolate", upgrade=None)])
    assert {x["requirement"] for x in iso["links"]} == {"6.3.1", "6.4.1", "DORA-Art9"}


def test_fix_path_upgrades_dependency(tmp_path, monkeypatch):
    repo = tmp_path / "finapp"
    shutil.copytree(FINAPP, repo)
    monkeypatch.setattr(team, "run_checkov", lambda root: [])
    monkeypatch.setattr(team, "knowledge_tools", lambda kg: [])
    monkeypatch.setattr(team, "_DEPS", [_dep()])
    fix = {"summary": "upgrade", "breaks_path_at_step": 1, "edits": [
        {"file": "app/requirements.txt", "find": "PyYAML==5.3.1", "replace": "PyYAML==5.4.1", "why": "patch"}]}
    client = MockClient([
        {"stop_reason": "tool_use", "content": [{"type": "tool_use", "id": "a", "name": "submit_result", "input": fix}]},
        {"stop_reason": "tool_use", "content": [{"type": "tool_use", "id": "b", "name": "submit_result",
                                                 "input": {"still_possible": False, "confidence": 0.9, "reasons": "ok"}}]},
    ])
    client.supports_structured_output = False
    path = {"id": "AP-01", "steps": [{"order": 1, "resource": "aws_lambda_function.statement_api"}]}
    res = team.fix_path(client, path, repo, kg=None, findings=[], cost=None, log_fn=lambda m: None)
    assert res["status"] == "blocked"
    assert res["rounds"][0]["dependencies"][0]["resolved"] is True
    assert any("+PyYAML==5.4.1" in d for d in res["diffs"])
    defender_prompt = client.calls[0]["messages"][0]["content"]
    assert "upgrade to 5.4" in defender_prompt and "requirements file" in defender_prompt
    recheck_prompt = client.calls[1]["messages"][0]["content"]
    assert "RESOLVED" in recheck_prompt


def test_report_has_dependency_section():
    result = {"root": "r", "created_at": "t", "model": "m", "resources": 1, "findings": 0, "paths": [],
              "dependencies": [_dep()], "cost": {"input_tokens": 1, "output_tokens": 1, "entries": []}}
    text = render(result)
    assert "## Application dependencies" in text and "high: patch → 5.4" in text and "2026-11-28" in text
