import textwrap

from agentsec.iac.context import context_for, loaded_files, neighbours, reference_graph
from agentsec.iac.terraform import load_inventory

TF = textwrap.dedent('''\
    resource "aws_iam_user" "raynor" {
      name = "raynor"
    }

    resource "aws_iam_policy" "p" {
      policy = file("policies/v1.json")
    }

    resource "aws_iam_user_policy_attachment" "a" {
      user       = aws_iam_user.raynor.name
      policy_arn = aws_iam_policy.p.arn
    }

    resource "null_resource" "versions" {
      provisioner "local-exec" {
        command = "aws iam create-policy-version --policy-arn ${aws_iam_policy.p.arn} --policy-document file://policies/v2.json"
      }
    }

    resource "aws_s3_bucket" "unrelated" {
      bucket = "x"
    }
    ''')


def _repo(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "v1.json").write_text('{"Action": "iam:SetDefaultPolicyVersion"}')
    (tmp_path / "policies" / "v2.json").write_text('{"Action": "*", "Resource": "*"}')
    return tmp_path, load_inventory(tmp_path)


def test_reference_graph_and_neighbours(tmp_path):
    root, inv = _repo(tmp_path)
    g = reference_graph(root, inv)
    assert g["aws_iam_user_policy_attachment.a"] == {"aws_iam_user.raynor", "aws_iam_policy.p"}
    assert neighbours(g, {"aws_iam_policy.p"}) == {"aws_iam_user_policy_attachment.a", "null_resource.versions"}


def test_loaded_files(tmp_path):
    root, _ = _repo(tmp_path)
    text = (root / "main.tf").read_text()
    assert loaded_files(root, text) == ["policies/v1.json", "policies/v2.json"]
    assert loaded_files(root, 'x = file("../../etc/passwd")') == []


def test_context_includes_attachment_and_policy_versions(tmp_path):
    root, inv = _repo(tmp_path)
    ctx = context_for(root, inv, {"aws_iam_user.raynor", "aws_iam_policy.p"})
    assert "aws_iam_user_policy_attachment.a" in ctx and "null_resource.versions" in ctx
    assert '"Action": "*", "Resource": "*"' in ctx  # the admin policy version the sceptic never saw
    assert "aws_s3_bucket.unrelated" not in ctx
    assert len(context_for(root, inv, {"aws_iam_policy.p"}, max_chars=100)) < 130
