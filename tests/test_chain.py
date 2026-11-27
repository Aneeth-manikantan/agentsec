import textwrap

from agentsec.agents.llm import MockClient
from agentsec.agents.team import chain_groups, chainer
from agentsec.iac.context import reference_graph
from agentsec.iac.terraform import load_inventory

TF = textwrap.dedent('''\
    resource "aws_iam_user" "wrex" {
      name = "wrex"
    }
    resource "aws_iam_access_key" "wrex" {
      user = aws_iam_user.wrex.name
    }
    resource "aws_lambda_function" "f" {
      environment {
        variables = { KEY = aws_iam_access_key.wrex.id }
      }
    }
    resource "aws_instance" "web" {
      ami = "x"
    }
    resource "aws_s3_bucket" "other" {
      bucket = "y"
    }
    ''')


def _p(pid, *resources):
    return {"id": pid, "title": pid, "goal": "g", "entry_point": "e", "skeptic": {"verdict": "confirmed"},
            "steps": [{"order": i + 1, "resource": r, "file": "main.tf", "start_line": 1, "end_line": 2,
                       "action": "a", "technique_id": "T1078", "evidence_checks": []} for i, r in enumerate(resources)]}


def test_chain_groups_join_paths_one_reference_apart(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    g = reference_graph(tmp_path, load_inventory(tmp_path))
    a = _p("AP-01", "aws_lambda_function.f", "aws_iam_access_key.wrex")  # leaked key
    b = _p("AP-02", "aws_iam_user.wrex", "aws_instance.web")  # what the user can reach
    c = _p("AP-03", "aws_s3_bucket.other")
    groups = chain_groups([a, b, c], g)
    assert [[p["id"] for p in grp] for grp in groups] == [["AP-01", "AP-02"]]


def test_chainer_returns_joined_path(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    joined = {"title": "Lambda leak to EC2", "goal": "g", "entry_point": "lambda", "impact": "i", "confidence": 0.8,
              "steps": _p("x", "aws_lambda_function.f", "aws_iam_access_key.wrex", "aws_iam_user.wrex",
                          "aws_instance.web")["steps"]}
    client = MockClient([{"stop_reason": "tool_use", "content": [
        {"type": "tool_use", "id": "s", "name": "submit_result", "input": {"paths": [joined]}}]}])
    client.supports_structured_output = False
    group = [_p("AP-01", "aws_lambda_function.f", "aws_iam_access_key.wrex"), _p("AP-02", "aws_iam_user.wrex")]
    out = chainer(client, group, tmp_path, load_inventory(tmp_path), [], None)
    assert out["found_by"] == "chain:AP-01+AP-02" and len(out["steps"]) == 4
    prompt = client.calls[0]["messages"][0]["content"]
    assert "aws_iam_access_key.wrex" in prompt and "Code around them" in prompt


def test_chainer_none_when_no_route(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    client = MockClient([{"stop_reason": "tool_use", "content": [
        {"type": "tool_use", "id": "s", "name": "submit_result", "input": {"paths": []}}]}])
    client.supports_structured_output = False
    assert chainer(client, [_p("AP-01", "aws_iam_user.wrex"), _p("AP-02", "aws_iam_user.wrex")], tmp_path,
                   load_inventory(tmp_path), [], None) is None
