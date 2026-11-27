import json
import textwrap
from types import SimpleNamespace

from agentsec.agents import team
from agentsec.agents.llm import MockClient
from agentsec.agents.team import _replace_once, apply_edits, fix_path, path_compliance, repo_diff

TF = textwrap.dedent('''\
    resource "aws_iam_user_policy" "p" {
      name   = "p"
      policy = <<EOF
    {"Statement": [{"Action": "*", "Effect": "Allow", "Resource": "*"}]}
    EOF
    }
    ''')


def test_replace_exact_and_whitespace_tolerant():
    text = 'resource "a" "b" {\n  x = 1\n  y = 2\n}\n'
    assert _replace_once(text, "  x = 1\n", "  x = 3\n")[1] == "exact"
    new, how = _replace_once(text, "x = 1\ny = 2", "x = 3\ny = 4")  # wrong indentation
    assert how == "whitespace-tolerant" and new == 'resource "a" "b" {\n  x = 3\n  y = 4\n}\n'
    new, how = _replace_once(text, "2:   x = 1", "x = 9")  # line-number prefix copied from read_file_lines
    assert how == "whitespace-tolerant" and "  x = 9\n" in new
    assert _replace_once(text, "z = 1", "z = 2")[0] is None


def test_apply_edits_rejects_invalid_hcl(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    changed, problems = apply_edits(tmp_path, [{"file": "main.tf", "find": 'name   = "p"', "replace": 'name = "p" {'}])
    assert changed == [] and "invalid HCL" in problems[0]
    changed, problems = apply_edits(tmp_path, [{"file": "../x.tf", "find": "a", "replace": "b"}])
    assert problems == ["../x.tf: file not found"]


class FakeMapper:
    def map_check(self, cid):
        links = {"CKV_A": [SimpleNamespace(framework="PCI DSS 4.0", requirement_id="7.2.1.3", section="7.2.1",
                                          confidence="medium", sources=["prowler"], review_status="draft")]}
        return SimpleNamespace(links=links.get(cid, []))


def test_path_compliance_uses_only_cited_and_real_checks():
    findings = [SimpleNamespace(resource="aws_iam_user_policy.p", check_id="CKV_A"),
                SimpleNamespace(resource="aws_iam_user_policy.p", check_id="CKV_B"),
                SimpleNamespace(resource="aws_s3_bucket.x", check_id="CKV_A")]
    path = {"steps": [
        {"order": 1, "resource": "aws_iam_user_policy.p", "evidence_checks": ["CKV_A", "CKV_FAKE"]},
        {"order": 2, "resource": "aws_s3_bucket.y", "evidence_checks": ["CKV_A"]},  # does not fail there
    ]}
    comp = path_compliance(path, findings, FakeMapper())
    assert [(c["requirement"], c["steps"]) for c in comp] == [("7.2.1", [1])]  # aggregated to requirement level
    s1 = path["steps"][0]["compliance"]
    assert s1["verified_checks"] == ["CKV_A"] and s1["unverified_checks"] == ["CKV_FAKE"]
    assert path["steps"][1]["compliance"]["links"] == []


def _submit(payload, tid):
    return {"stop_reason": "tool_use", "content": [{"type": "tool_use", "id": tid, "name": "submit_result",
                                                    "input": payload}]}


def test_fix_path_retries_until_blocked(tmp_path, monkeypatch):
    (tmp_path / "main.tf").write_text(TF)
    monkeypatch.setattr(team, "run_checkov", lambda root: [])
    monkeypatch.setattr(team, "knowledge_tools", lambda kg: [])
    bad = {"summary": "s1", "breaks_path_at_step": 1, "edits": [{"file": "main.tf", "find": "nope", "replace": "x",
                                                                  "why": "w"}]}
    good = {"summary": "s2", "breaks_path_at_step": 1, "edits": [{"file": "main.tf", "find": '"Action": "*"',
                                                                   "replace": '"Action": "s3:GetObject"', "why": "w"}]}
    client = MockClient([
        _submit(bad, "a"),  # round 1: edit cannot be applied
        _submit(good, "b"),  # round 2: applies
        _submit({"still_possible": False, "confidence": 0.9, "reasons": "action scoped"}, "c"),  # re-attack
    ])
    client.supports_structured_output = False
    path = {"id": "AP-01", "steps": []}
    res = fix_path(client, path, tmp_path, kg=None, findings=[], cost=None, log_fn=lambda m: None)
    assert res["status"] == "blocked" and len(res["rounds"]) == 2
    assert res["rounds"][0]["apply_problems"] and "recheck" in res["rounds"][1]
    assert '"Action": "s3:GetObject"' in res["diffs"][0]
    # the second defender call carried the failure as feedback
    second_user = client.calls[1]["messages"][0]["content"]
    assert "None of your edits could be applied" in second_user and "round 2" in second_user
    assert (tmp_path / "main.tf").read_text() == TF  # original untouched


def test_repo_diff(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    (a / "m.tf").write_text("x = 1\n")
    (b / "m.tf").write_text("x = 2\n")
    assert "-x = 1" in repo_diff(a, b)[0] and json.dumps(repo_diff(a, a)) == "[]"


def test_cited_code(tmp_path):
    from agentsec.agents.team import cited_code

    (tmp_path / "m.tf").write_text("a\nb\nc\nd\n")
    text = cited_code(tmp_path, {"steps": [{"order": 1, "file": "m.tf", "start_line": 2, "end_line": 3},
                                           {"order": 2, "file": "../etc/passwd", "start_line": 1, "end_line": 1}]})
    assert "Step 1: m.tf:2-3\n2: b\n3: c" in text and "does not exist" in text
