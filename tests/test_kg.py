import json

import pytest

from agentsec.kg.build import load_prowler
from agentsec.kg.ids import norm_control, resolve_technique


@pytest.mark.parametrize("raw,expected", [
    ("ac-2.1", "AC-2(1)"), ("AC-02", "AC-2"), ("AC-02(01)", "AC-2(1)"), ("ac_2_1", "AC-2(1)"),
    ("ac_17_b", "AC-17"), ("ac_2_3_a", "AC-2(3)"), ("si-4", "SI-4"), (None, None),
])
def test_norm_control(raw, expected):
    assert norm_control(raw) == expected


def test_resolve_technique_follows_chain():
    replaced = {"T1": "T2", "T2": "T3"}
    assert resolve_technique("T1", replaced) == "T3"
    assert resolve_technique("T9", replaced) == "T9"


def test_load_prowler_both_layouts(tmp_path):
    legacy = {"Framework": "PCI", "Version": "4.0", "Requirements": [
        {"Id": "1.2.5.6", "Name": "cloudfront", "Checks": ["cf_https"], "Attributes": [{"Section": "1.2.5: NSCs"}]}]}
    universal = {"framework": "DORA", "version": "2022/2554", "requirements": [
        {"id": "DORA-Art9", "name": "Protection", "attributes": {"ArticleTitle": "Protection"},
         "checks": {"aws": ["s3_bucket_public_access"], "azure": ["x"]}}]}
    (tmp_path / "a.json").write_text(json.dumps(legacy))
    (tmp_path / "b.json").write_text(json.dumps(universal))
    assert load_prowler(tmp_path / "a.json") == [("PCI", "4.0", "1.2.5.6", "cloudfront", "1.2.5: NSCs", "cf_https")]
    assert load_prowler(tmp_path / "b.json") == [
        ("DORA", "2022/2554", "DORA-Art9", "Protection", "Protection", "s3_bucket_public_access")]


# ---- integration: need the built database ----

def test_revoked_technique_resolves(kg):
    t = kg.technique("T1562.008")
    assert t["id"] == "T1685.002" and t["resolved_from"] == "T1562.008"


def test_s3_public_access_compliance_matches_feasibility(kg):
    c = kg.compliance_for_prowler_check("s3_bucket_public_access")
    assert {r["requirement_id"].split(".")[0] for r in c["PCI"]} == {"1", "3", "10", "A1", "A3"}
    assert [r["requirement_id"] for r in c["DORA"]] == ["DORA-Art9"]


def test_log4shell_context(kg):
    ctx = kg.cve_context("CVE-2021-44228")
    assert ctx["in_kev"]
    assert any(t["technique_id"] == "T1190" for t in ctx["techniques_direct"])


def test_nist_controls_normalised(kg):
    assert all("-0" not in c for c in kg.nist_for_technique("T1530"))
