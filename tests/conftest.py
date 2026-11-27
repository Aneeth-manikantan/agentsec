import pytest

from agentsec.paths import KG_DB


@pytest.fixture(scope="session")
def kg():
    if not KG_DB.exists():
        pytest.skip("knowledge.duckdb not built (run `agentsec kg build`)")
    from agentsec.kg.query import KnowledgeGraph

    return KnowledgeGraph()
