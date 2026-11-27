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


def test_link_dependency_evidence():
    paths = [{"steps": [
        {"resource": "aws_lambda_function.statement_api", "action": "Trigger YAML deserialization (CVE-2020-14343)",
         "evidence_checks": []},
        {"resource": "aws_lambda_function.statement_api", "action": "Invoke the function", "evidence_checks": []},
        {"resource": "aws_s3_bucket.x", "action": "pyyaml somewhere else", "evidence_checks": []}]}]
    assert team.link_dependency_evidence(paths, [_dep()]) == 1
    s = paths[0]["steps"]
    assert s[0]["evidence_checks"] == ["CVE-2020-14343"] and s[0]["auto_evidence"] == ["CVE-2020-14343"]
    assert s[1]["evidence_checks"] == [] and s[2]["evidence_checks"] == []
    assert team.link_dependency_evidence(paths, [_dep()]) == 0  # idempotent
    unreachable = [{"steps": [{"resource": "aws_lambda_function.statement_api", "action": "PyYAML flaw",
                               "evidence_checks": []}]}]
    assert team.link_dependency_evidence(unreachable, [_dep(reach="not_imported")]) == 0


def test_dependency_context_shows_app_code(monkeypatch):
    monkeypatch.setattr(team, "_DEPS", [_dep()])
    ctx = team.dependency_context(FINAPP, {"steps": [{"resource": "aws_lambda_function.statement_api"}]})
    assert "CVE-2020-14343" in ctx and "yaml.load(event.get" in ctx and "Code (app/handler.py)" in ctx
    assert team.dependency_context(FINAPP, {"steps": [{"resource": "aws_s3_bucket.cardholder_data"}]}) == ""


def test_requirements_edit_ignores_case(tmp_path):
    (tmp_path / "requirements.txt").write_text("PyYAML==5.3.1\nrequests==2.25.0\n")
    changed, problems = team.apply_edits(tmp_path, [{"file": "requirements.txt", "find": "pyyaml==5.3.1",
                                                     "replace": "PyYAML==5.4.1", "why": "w"}])
    assert changed == ["requirements.txt"] and problems == []
    assert (tmp_path / "requirements.txt").read_text() == "PyYAML==5.4.1\nrequests==2.25.0\n"


def test_select_fixes_skips_chain_members_and_respects_budget():
    ps = [{"id": "CH-01", "found_by": "chain:AP-01+AP-02"}, {"id": "AP-01"}, {"id": "AP-02"}, {"id": "AP-03"},
          {"id": "AP-04"}]
    assert [p["id"] for p in team.select_fixes(ps, 4, None, 0)] == ["CH-01", "AP-03", "AP-04"]
    assert [p["id"] for p in team.select_fixes(ps, 4, 150000, 100000)] == ["CH-01"]  # 50k left → 1 fix
    assert [p["id"] for p in team.select_fixes(ps, 4, 150000, 149000)] == ["CH-01"]  # always at least one


def test_defender_sees_current_code_and_requirements(monkeypatch):
    monkeypatch.setattr(team, "_DEPS", [_dep()])
    client = MockClient([{"stop_reason": "tool_use", "content": [{"type": "tool_use", "id": "a", "name": "submit_result",
                                                                  "input": {"summary": "s", "breaks_path_at_step": 1,
                                                                            "edits": []}}]}])
    client.supports_structured_output = False
    path = {"id": "AP-01", "steps": [{"order": 1, "resource": "aws_lambda_function.statement_api"},
                                     {"order": 2, "resource": "aws_iam_role_policy.statement_api"}]}
    team.defender(client, path, [], None, root=FINAPP)
    prompt = client.calls[0]["messages"][0]["content"]
    assert 'Action = "s3:*"' in prompt  # the real HCL, so `find` can be copied exactly
    assert "# app/requirements.txt\nPyYAML==5.3.1" in prompt
