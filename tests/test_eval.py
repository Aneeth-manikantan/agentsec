from agentsec.eval.runner import load_ground_truth, render, score
from agentsec.paths import ROOT


def _result(paths):
    return {"paths": paths, "cost": {"input_tokens": 1000, "output_tokens": 100}}


def test_score():
    truth = {"key_resources": ["aws_iam_user.a", "aws_iam_role.admin", "aws_iam_policy.p"], "min_hits": 2,
             "techniques": ["T1098"]}
    paths = [
        {"id": "AP-01", "skeptic": {"verdict": "confirmed"}, "fix": {"status": "blocked"},
         "steps": [{"resource": "aws_iam_user.a", "technique_id": "T1098.001"},
                   {"resource": "aws_iam_role.admin", "technique_id": "T1078"}]},
        {"id": "AP-02", "skeptic": {"verdict": "confirmed"}, "steps": [{"resource": "aws_s3_bucket.x"}]},
        {"id": "AP-03", "skeptic": {"verdict": "rejected"},
         "steps": [{"resource": "aws_iam_user.a"}, {"resource": "aws_iam_policy.p"}]},
    ]
    s = score(_result(paths), truth)
    assert s["found"] and s["on_route_paths"] == ["AP-01"] and s["best_hits"] == 2
    assert (s["off_route_confirmed"], s["rejected_on_route"], s["fixes_blocked"]) == (1, 1, 1)
    assert s["technique_overlap"] == ["T1098"] and s["tokens"] == 1100
    assert "found in 1 of 1" in render({"x": s}, "m", 1000)


def test_ground_truth_resources_exist():
    """Every key resource must really be declared in that scenario's Terraform."""
    gt = load_ground_truth()
    root = ROOT / gt["root"]
    if not root.exists():
        import pytest
        pytest.skip("CloudGoat not cloned")
    from agentsec.iac.terraform import load_inventory

    for name, truth in gt["scenarios"].items():
        target = ROOT / truth["path"] if truth.get("path") else root / name / "terraform"
        addresses = {r.checkov_address for r in load_inventory(target)}
        assert set(truth["key_resources"]) <= addresses, (name, set(truth["key_resources"]) - addresses)
