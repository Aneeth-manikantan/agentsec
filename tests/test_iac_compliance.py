import json
import textwrap

from agentsec.compliance.mapper import ComplianceMapper, load_crosswalk
from agentsec.iac.checkov_runner import parse_checkov_json
from agentsec.iac.terraform import load_inventory

TF = textwrap.dedent('''\
    provider "aws" {
      region = "eu-central-1"
    }

    resource "aws_s3_bucket" "data" {
      bucket = "cardholder-data"
      tags = { Name = "x}" }
    }

    resource aws_iam_policy "admin" {
      name   = "admin"
      policy = jsonencode({
        Statement = [{ Action = "*", Effect = "Allow", Resource = "*" }]
      })
    }
    ''')


def test_inventory_lines_and_attributes(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    inv = {r.address: r for r in load_inventory(tmp_path)}
    assert set(inv) == {"aws_s3_bucket.data", "aws_iam_policy.admin"}
    s3 = inv["aws_s3_bucket.data"]
    assert (s3.file, s3.start_line, s3.end_line) == ("main.tf", 5, 8)  # brace inside a string is ignored
    assert s3.attributes["bucket"] == "cardholder-data"
    assert (inv["aws_iam_policy.admin"].start_line, inv["aws_iam_policy.admin"].end_line) == (10, 15)


def test_parse_checkov_json():
    raw = {"check_type": "terraform", "results": {"failed_checks": [{
        "check_id": "CKV_AWS_18", "check_name": "S3 logging", "resource": "aws_s3_bucket.data",
        "file_path": "/s3.tf", "file_line_range": [1, 13], "guideline": "https://example"}]}}
    [f] = parse_checkov_json(json.dumps(raw))
    assert (f.check_id, f.file, f.start_line, f.end_line) == ("CKV_AWS_18", "s3.tf", 1, 13)


class FakeKG:
    def __init__(self, mapping):
        self.mapping = mapping

    def compliance_for_prowler_check(self, check):
        return self.mapping.get(check, {})


def _mapper(tmp_path, kg, extra=None):
    (tmp_path / "cw.yaml").write_text(textwrap.dedent("""\
        meta: {status: draft}
        crosswalk:
          CK_EQ: {prowler: [p_eq], rel: equal, why: same}
          CK_INT: {prowler: [p_eq], rel: intersects, why: overlap}
          CK_NONE: {prowler: [], rel: none, why: nothing}
        """))
    return ComplianceMapper(kg, tmp_path / "cw.yaml", extra_sources=extra)


def test_mapper_confidence_rules(tmp_path):
    kg = FakeKG({"p_eq": {"PCI": [{"requirement_id": "7.2.1", "requirement_name": "n", "section": "s"}]}})
    m = _mapper(tmp_path, kg)
    assert m.map_check("CK_EQ").confidence == "medium"
    assert m.map_check("CK_INT").confidence == "low"
    assert m.map_check("CK_NONE").confidence == "gap"
    assert m.map_check("CK_UNKNOWN").relationship == "unmapped"
    assert m.map_check("CK_EQ").links[0].review_status == "draft"
    agreed = _mapper(tmp_path, kg, extra={"securityhub": {"p_eq": {"7.2.1"}}})
    link = agreed.map_check("CK_EQ").links[0]
    assert link.confidence == "high" and link.sources == ["prowler", "securityhub"]


def test_crosswalk_only_names_known_prowler_checks(kg):
    known = kg.prowler_checks()
    _, cw = load_crosswalk()
    unknown = [(k, p) for k, v in cw.items() for p in (v.get("prowler") or []) if p not in known]
    assert unknown == []
    assert all(v.get("rel") in {"equal", "intersects", "none"} for v in cw.values())
