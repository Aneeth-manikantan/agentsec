from agentsec.report.evidence import render


def _step(order, resource, checks):
    return {"order": order, "resource": resource, "file": "main.tf", "start_line": 1, "end_line": 2,
            "action": 'Use "public" <url>', "technique_id": "T1190",
            "compliance": {"verified_checks": checks, "unverified_checks": [], "links": []}}


def _link(fw, req, checks, steps, section=""):
    return {"framework": fw, "requirement": req, "section": section or f"{req}: text", "confidence": "medium",
            "sources": ["prowler"], "review_status": "draft", "via_checkov": checks, "steps": steps}


def _result():
    piece = {"id": "AP-01", "title": "piece", "found_by": "identity", "goal": "g", "entry_point": "url",
             "impact": "i", "skeptic": {"verdict": "confirmed", "confidence": 0.9},
             "steps": [_step(1, "aws_iam_role_policy.p", ["CKV_AWS_289"])],
             "compliance": [_link("PCI DSS 4.0", "7.2.1", ["CKV_AWS_289"], [1])]}
    chain = {"id": "CH-01", "title": "chain", "found_by": "chain:AP-01", "goal": "g", "entry_point": "url",
             "impact": "card data", "skeptic": {"verdict": "confirmed", "confidence": 0.9},
             "steps": [_step(1, "aws_lambda_function.f", ["CVE-1"]), _step(2, "aws_iam_role_policy.p", ["CKV_AWS_289"]),
                       _step(3, "aws_s3_bucket.b", ["CKV_AWS_18"])],
             "compliance": [_link("PCI DSS 4.0", "6.3.3", ["CVE-1"], [1]),
                            _link("PCI DSS 4.0", "7.2.1", ["CKV_AWS_289"], [2]),
                            _link("PCI DSS 4.0", "10.2.1", ["CKV_AWS_18"], [3])],
             "fix": {"status": "blocked", "scanner_resolved": [], "scanner_new": [], "diffs": [],
                     "rounds": [{"round": 1, "defender": {"summary": "s"}, "apply_problems": [],
                                 "dependencies": [{"advisory": "CVE-1", "package": "x", "was": "1", "now": "2",
                                                   "resolved": True}]}]}}
    open_ = {"id": "AP-02", "title": "open one", "found_by": "network", "goal": "g", "entry_point": "sg",
             "impact": "i", "skeptic": {"verdict": "confirmed", "confidence": 0.8},
             "steps": [_step(1, "aws_db_instance.d", ["CKV_AWS_17"])],
             "compliance": [_link("PCI DSS 4.0", "1.3.1", ["CKV_AWS_17"], [1])]}
    rejected = {"id": "AP-03", "title": "nope", "found_by": "data", "goal": "g", "entry_point": "e", "impact": "i",
                "skeptic": {"verdict": "rejected", "confidence": 0.9},
                "steps": [_step(1, "aws_s3_bucket.z", ["CKV_AWS_20"])],
                "compliance": [_link("PCI DSS 4.0", "3.5.1", ["CKV_AWS_20"], [1])]}
    return {"root": "r", "created_at": "t", "model": "m", "resources": 10, "findings": 40,
            "paths": [piece, chain, open_, rejected], "cost": {"input_tokens": 1, "output_tokens": 1, "entries": []}}


def test_noise_cut_counts_routes_and_cited_warnings():
    text = render(_result())
    assert "**40 warnings** on 10 resources" in text
    assert "**2 distinct attack route(s)** (3 confirmed paths" in text  # AP-01 is a piece of CH-01
    assert "**4 of the 40 warnings**" in text  # CVE-1, 289, 18 on the chain + 17 on AP-02; rejected AP-03 not counted
    assert "**1 of 2**" in text and "removed by the fixes: 1 of 4" in text


def test_route_diagrams_skip_pieces_and_escape_labels():
    text = render(_result())
    routes = text.split("## Attack routes")[1].split("## For auditors")[0]
    assert "### CH-01" in routes and "### AP-02" in routes and "### AP-01" not in routes and "AP-03" not in routes
    assert "```mermaid" in routes and "#quot;public#quot; #lt;url#gt;" in routes
    assert "class S1 fixed" in routes  # the CVE step was fixed by the upgrade
    assert "Open: no fix held" in routes


def test_auditor_view_status_is_per_weakness():
    text = render(_result())
    rows = {line.split(" | ")[1].split()[0]: line for line in text.split("## For auditors")[1].split("✓ =")[0].splitlines()
            if line.startswith("| PCI DSS")}
    assert "| fixed |" in rows["6.3.3"] and "CVE-1 on `aws_lambda_function.f` ✓" in rows["6.3.3"]
    # the route is closed by the upgrade, but the IAM and logging weaknesses are still in the code
    assert "route blocked, weakness open" in rows["7.2.1"] and "| CH-01 |" in rows["7.2.1"]
    assert "route blocked, weakness open" in rows["10.2.1"]
    assert "| open |" in rows["1.3.1"]
    assert "3.5.1" not in rows  # rejected paths are not evidence
    assert "6.3.3: text" not in rows["6.3.3"]  # section does not repeat the requirement ID
    assert list(rows) == ["1.3.1", "6.3.3", "7.2.1", "10.2.1"]
