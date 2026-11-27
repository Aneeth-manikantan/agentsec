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

    def securityhub_requirements(self, control):
        return {"S3.8": [{"framework": "PCI", "requirement_id": "7.2.1", "title": "t"}],
                "X.1": [{"framework": "PCI", "requirement_id": "1.4.4", "title": "x"}]}.get(control, [])


def _mapper(tmp_path, kg, extra=None):
    (tmp_path / "cw.yaml").write_text(textwrap.dedent("""\
        meta: {status: draft}
        crosswalk:
          CK_EQ: {prowler: [p_eq], rel: equal, why: same}
          CK_INT: {prowler: [p_eq], rel: intersects, why: overlap}
          CK_NONE: {prowler: [], rel: none, why: nothing}
          CK_BOTH: {prowler: [p_eq], rel: equal, why: same, sh: [S3.8], sh_rel: equal}
          CK_SH_ONLY: {prowler: [], rel: none, why: none in prowler, sh: [X.1], sh_rel: equal}
        """))
    return ComplianceMapper(kg, tmp_path / "cw.yaml", extra_sources=extra)


def test_mapper_confidence_rules(tmp_path):
    kg = FakeKG({"p_eq": {"PCI": [{"requirement_id": "7.2.1.3", "requirement_name": "n", "section": "s"}]}})
    m = _mapper(tmp_path, kg)
    assert m.map_check("CK_EQ").confidence == "medium"
    assert m.map_check("CK_EQ").links[0].requirement_id == "7.2.1"  # aggregated to requirement level
    assert m.map_check("CK_INT").confidence == "low"
    assert m.map_check("CK_NONE").confidence == "gap"
    assert m.map_check("CK_UNKNOWN").relationship == "unmapped"
    assert m.map_check("CK_EQ").links[0].review_status == "draft"
    # Prowler testing item 7.2.1.3 and Security Hub requirement 7.2.1 agree at requirement level
    link = m.map_check("CK_BOTH").links[0]
    assert link.confidence == "high" and link.sources == ["prowler", "aws_securityhub"]
    assert link.via_securityhub == ["S3.8"]
    sh_only = m.map_check("CK_SH_ONLY")
    assert sh_only.relationship == "equal" and sh_only.links[0].requirement_id == "1.4.4"
    assert sh_only.confidence == "medium"
    extra = _mapper(tmp_path, kg, extra={"gap_reviewed": {"CK_NONE": {"7.2.2"}}})
    assert extra.map_check("CK_NONE").links[0].sources == ["gap_reviewed"]


def test_parse_securityhub_page():
    from agentsec.kg.securityhub import parse_controls, pci4_controls

    page = textwrap.dedent("""\
        ## [S3.8] S3 general purpose buckets should block public access
        **Related requirements:** PCI DSS v3.2.1/1.2.1, PCI DSS v4.0.1/1.4.4, CRI Profile v2.2/PR.AA-05.02
        ### Remediation
        ## [IAM.1] IAM policies should not allow full "\\\\*" administrative privileges
        **Related requirements:** PCI DSS v3.2.1/7.2.1
        """)
    c = parse_controls(page)
    assert c[0] == {"control_id": "S3.8", "title": "S3 general purpose buckets should block public access",
                    "pci": ["1.4.4"], "cri": ["PR.AA-05.02"]}
    assert c[1]["pci"] == []  # v3.2.1 only: not a v4.0.1 link
    std = "intro\\n## Controls that apply to PCI DSS v4.0.1\\n[[S3.8] S3 block](s3-controls.md#s3-8)\\n"
    assert pci4_controls(std.replace("\\\\n", "\\n")) == {"S3.8": "s3-controls.md"}


def test_crosswalk_only_names_known_prowler_checks(kg):
    known = kg.prowler_checks()
    _, cw = load_crosswalk()
    unknown = [(k, p) for k, v in cw.items() for p in (v.get("prowler") or []) if p not in known]
    assert unknown == []
    assert all(v.get("rel") in {"equal", "intersects", "none"} for v in cw.values())


def test_crosswalk_securityhub_controls_exist(kg):
    _, cw = load_crosswalk()
    known = {r[0] for r in kg.con.execute("select control_id from securityhub_control").fetchall()}
    assert [(k, c) for k, v in cw.items() for c in (v.get("sh") or []) if c not in known] == []
    assert all(v.get("sh_rel", "none") in {"equal", "intersects", "none"} for v in cw.values())
