from pathlib import Path

import duckdb
import pytest

from agentsec.agents import team
from agentsec.agents.llm import MockClient
from agentsec.iac.context import reference_graph
from agentsec.iac.terraform import load_inventory
from agentsec.kg.graph import GraphIndex
from agentsec.paths import KG_DB

FINAPP = Path(__file__).resolve().parents[1] / "testbeds" / "finapp"


@pytest.fixture(scope="module")
def g():
    if not KG_DB.exists():
        pytest.skip("knowledge.duckdb not built")
    con = duckdb.connect(str(KG_DB), read_only=True)
    if not con.execute("select count(*) from information_schema.tables where table_name = 'node'").fetchone()[0]:
        pytest.skip("graph tables not built (run `agentsec kg build`)")
    idx = GraphIndex(con)
    inv = load_inventory(FINAPP)

    class F:
        def __init__(self, r, c, n):
            self.resource, self.check_id, self.check_name = r, c, n

    findings = [F("aws_iam_role_policy.statement_api", "CKV_AWS_290", "IAM write access without constraints")]
    deps = [{"resource": "aws_lambda_function.statement_api", "advisory": "CVE-2020-14343",
             "cves": ["CVE-2020-14343"], "reachability": "symbol_used", "summary": "PyYAML FullLoader"}]
    idx.add_environment(inv, reference_graph(FINAPP, inv), findings, deps)
    return idx


def test_graph_links_sources(g):
    # Log4Shell: KEV → technique (Mappings Explorer) and KEV → weakness → attack pattern
    rels = {(rel, other) for _, rel, other, _ in g.edges_of("cve:CVE-2021-44228")}
    assert ("exploited_via", "technique:T1190") in rels
    assert any(rel == "has_weakness" for rel, _ in rels)
    assert g.paths("technique:T1562.008", "technique", max_hops=1, avoid=())[0][-1] == "technique:T1685.002"


def test_environment_joined_to_knowledge(g):
    path = g.paths("res:aws_lambda_function_url.statement_api", "technique", max_hops=3)[0]
    assert path[0] == "res:aws_lambda_function_url.statement_api" and path[-1].startswith("technique:")
    pci = g.paths("res:aws_iam_role_policy.statement_api", "pci", max_hops=3)
    assert pci and all(p[-1].startswith("pci:") for p in pci)
    s = g.resource_summary("aws_lambda_function.statement_api")
    assert "T1648 Serverless Execution" in s and "CVE-2020-14343" in s
    assert "Credentials In Files" not in g.resource_summary("aws_s3_bucket.cardholder_data")


def test_search(g):
    hits = g.search("serverless execution", kinds=["technique"])
    assert hits[0]["node"].startswith("technique:") and "Serverless" in hits[0]["label"]


def test_graph_tools_and_attacker_prompt(g, monkeypatch):
    monkeypatch.setattr(team, "_GRAPH", g)
    tools = {t.name: t for t in team.graph_tools()}
    assert any("PCI DSS" in p for p in tools["graph_paths"].fn("res:aws_iam_role_policy.statement_api", "pci", 3))
    assert tools["search_knowledge"].fn("public facing application exploit", "technique")
    client = MockClient([{"stop_reason": "tool_use", "content": [
        {"type": "tool_use", "id": "a", "name": "submit_result", "input": {"paths": []}}]}])
    client.supports_structured_output = False

    class F:
        resource, check_id, check_name = "aws_iam_role_policy.statement_api", "CKV_AWS_290", "x"

    team.attacker(client, "identity", load_inventory(FINAPP), [F()], [], None)
    prompt = client.calls[0]["messages"][0]["content"]
    assert "Knowledge graph context" in prompt and "aws_iam_role_policy.statement_api; service" in prompt


def test_paths_stop_at_requirements_and_search_hides_retired(g):
    for p in g.paths("checkov:CKV_AWS_286", "pci", max_hops=5):
        assert not any(x.startswith(("dora:", "nist:", "cri:")) for x in p[2:-1:2])
    assert all(h["node"] != "technique:T1522" for h in g.search("cloud instance metadata api", kinds=["technique"]))


def test_resolve_bare_ids(g):
    assert g.resolve("T1530") == "technique:T1530"
    assert g.resolve("cve-2021-44228") == "cve:CVE-2021-44228"
    assert g.resolve("CKV_AWS_18") == "checkov:CKV_AWS_18"
    assert g.resolve("PCI DSS 10.2.1") == "pci:10.2.1"
    assert g.resolve("aws_lambda_function.statement_api") == "res:aws_lambda_function.statement_api"
    with pytest.raises(KeyError, match="Closest matches"):
        g.resolve("serverless lambda function")


def test_graph_tool_errors_explain_themselves(g, monkeypatch):
    monkeypatch.setattr(team, "_GRAPH", g)
    tools = {t.name: t for t in team.graph_tools()}
    assert tools["graph_neighbourhood"].fn("T1530", "aws")  # bare ID accepted
    with pytest.raises(ValueError, match="unknown kind"):
        tools["graph_paths"].fn("CKV_AWS_18", "banana", 3)
    assert "No path" in tools["graph_paths"].fn("CVE-2021-44228", "pci", 4)
    with pytest.raises(ValueError, match="empty"):
        tools["search_knowledge"].fn("", "")


def test_graph_integrity():
    if not KG_DB.exists():
        pytest.skip("knowledge.duckdb not built")
    con = duckdb.connect(str(KG_DB), read_only=True)
    q = lambda s: con.execute(s).fetchone()[0]  # noqa: E731
    assert q("""select count(*) from edge e where not exists (select 1 from node n where n.id = e.src)
                or not exists (select 1 from node n where n.id = e.dst)""") == 0
    assert q("select count(*) from node where label is null or label = ''") == 0
    assert q("select count(*) from node where kind = 'pci' and label not like 'PCI DSS %'") == 0
    sources = {r[0] for r in con.execute("select distinct source from edge").fetchall()}
    assert {"attack", "mappings_explorer", "kev", "cwe", "capec", "prowler", "aws_securityhub", "crosswalk",
            "gap_mapping", "resource_types"} <= sources
