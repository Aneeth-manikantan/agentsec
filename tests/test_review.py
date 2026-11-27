import yaml

from agentsec.compliance import review as rv

CW = """# comment stays
meta: {status: draft}
crosswalk:
  # group comment
  CKV_A:  {prowler: [p1], rel: equal, why: same, sh: [S3.8], sh_rel: equal}
  CKV_B:  {prowler: [p2], rel: intersects, why: overlap}
"""


def test_crosswalk_review_keeps_comments(tmp_path):
    p = tmp_path / "cw.yaml"
    p.write_text(CW)
    rv.decide_crosswalk("CKV_A", "accept", "Jane Doe", p)
    rv.decide_crosswalk("CKV_B", "reject", "Jane, Doe}", p)
    text = p.read_text()
    assert "# comment stays" in text and "# group comment" in text
    cw = yaml.safe_load(text)["crosswalk"]
    assert cw["CKV_A"]["reviewed_by"] == "Jane Doe" and cw["CKV_A"]["rel"] == "equal"
    assert cw["CKV_B"]["rel"] == "none" and cw["CKV_B"]["reviewed_by"] == "Jane  Doe"
    assert [x["check_id"] for x in rv.crosswalk_drafts(p)] == []


def test_gap_review(tmp_path):
    p = tmp_path / "gap.yaml"
    p.write_text(yaml.safe_dump({"meta": {}, "gaps": {"CKV_P": {"name": "privesc", "links": [
        {"framework": "PCI", "requirement": "7.2.1", "rel": "subset_of", "why": "w", "status": "draft"},
        {"framework": "PCI", "requirement": "1.2.5", "rel": "subset_of", "why": "w", "status": "draft"}]}}}))
    assert len(rv.gap_drafts(p)) == 2
    rv.decide_gap("CKV_P", "7.2.1", "accept", "QSA", "fits least privilege", path=p)
    rv.decide_gap("CKV_P", "1.2.5", "edit", "QSA", new_requirement="7.2.2", path=p)
    links = yaml.safe_load(p.read_text())["gaps"]["CKV_P"]["links"]
    assert [(x["requirement"], x["status"], x["reviewed_by"]) for x in links] == [
        ("7.2.1", "accepted", "QSA"), ("7.2.2", "accepted", "QSA")]
    assert links[0]["review_note"] == "fits least privilege" and rv.gap_drafts(p) == []
