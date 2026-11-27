import yaml

from agentsec.compliance import gap_agent
from agentsec.compliance.mapper import ComplianceMapper


def test_validate_drops_unknown_requirements():
    pci, dora = {"7.2.1": "x", "8.6.3": "y"}, {"DORA-Art9": "Protection"}
    links = [
        {"framework": "PCI", "requirement": "7.2.1.3", "relationship": "subset_of", "rationale": "r", "confidence": 0.9},
        {"framework": "PCI", "requirement": "99.9.9", "relationship": "equal", "rationale": "made up", "confidence": 1},
        {"framework": "DORA", "requirement": "Article 9", "relationship": "intersects", "rationale": "r", "confidence": 0.5},
        {"framework": "PCI", "requirement": "8.6.3", "relationship": "related", "rationale": "bad rel", "confidence": 1},
    ]
    out = gap_agent.validate(links, pci, dora)
    assert [(link["requirement"], link["rel"], link["status"]) for link in out] == [
        ("7.2.1", "subset_of", "draft"), ("DORA-Art9", "intersects", "draft")]


def test_save_keeps_reviewed_links(tmp_path):
    path = tmp_path / "gap.yaml"
    path.write_text(yaml.safe_dump({"gaps": {"CKV_X": {"name": "n", "links": [
        {"framework": "PCI", "requirement": "7.2.1", "rel": "subset_of", "why": "human ok", "status": "accepted",
         "reviewed_by": "A"},
        {"framework": "PCI", "requirement": "1.2.5", "rel": "subset_of", "why": "old draft", "status": "draft"}]}}}))
    new = [{"framework": "PCI", "requirement": "7.2.1", "rel": "equal", "why": "new", "status": "draft"},
           {"framework": "PCI", "requirement": "8.6.3", "rel": "subset_of", "why": "new2", "status": "draft"}]
    gap_agent.save({"CKV_X": new}, {"CKV_X": "n"}, "model", path)
    links = yaml.safe_load(path.read_text())["gaps"]["CKV_X"]["links"]
    assert [(link["requirement"], link["status"]) for link in links] == [("7.2.1", "accepted"), ("8.6.3", "draft")]


class KG:
    def compliance_for_prowler_check(self, c):
        return {}

    def securityhub_requirements(self, c):
        return []


def test_mapper_uses_gap_status(tmp_path):
    cw = tmp_path / "cw.yaml"
    cw.write_text("meta: {status: draft}\ncrosswalk: {}\n")
    gap = tmp_path / "gap.yaml"
    gap.write_text(yaml.safe_dump({"gaps": {"CKV_P": {"links": [
        {"framework": "PCI", "requirement": "7.2.1", "rel": "subset_of", "why": "w", "status": "accepted"},
        {"framework": "PCI", "requirement": "7.2.2", "rel": "subset_of", "why": "w", "status": "draft"},
        {"framework": "DORA", "requirement": "DORA-Art9", "rel": "subset_of", "why": "w", "status": "rejected"}]}}}))
    links = {link.requirement_id: link for link in ComplianceMapper(KG(), cw, gap_path=gap).map_check("CKV_P").links}
    assert set(links) == {"7.2.1", "7.2.2"}
    assert (links["7.2.1"].confidence, links["7.2.1"].review_status) == ("medium", "reviewed")
    assert (links["7.2.2"].confidence, links["7.2.2"].review_status) == ("low", "draft")
