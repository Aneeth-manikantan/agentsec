import json

from agentsec.agents import router
from agentsec.agents.llm import CostLog, MockClient, Tool, run_agent
from agentsec.agents.router import Task


def test_router_by_task_and_sensitivity():
    assert router.pick(Task.PARSE).model == "claude-haiku-5-5"
    assert router.pick(Task.PARSE, {"iam"}).tier == 2  # sensitive work starts at tier 2
    assert router.pick(Task.CHAIN_ATTACK).model == "claude-fable-5-2"
    assert router.escalate(router.pick(Task.FIX)).tier == 3
    assert router.escalate(router.TIERS[3]) is None
    assert router.needs_escalation(0.4) and router.needs_escalation(None)
    assert router.needs_escalation(0.9, disagreement=True) and not router.needs_escalation(0.9)


def test_cost():
    assert router.cost_usd("claude-fable-5-2", 1_000_000, 0) == 8.0
    assert router.cost_usd("claude-haiku-5-5", 0, 1_000_000) == 0.5


def _echo_tool(calls):
    def fn(technique_id):
        calls.append(technique_id)
        return {"id": technique_id, "name": "Data from Cloud Storage"}
    return Tool("get_technique", "x", {"type": "object", "properties": {"technique_id": {"type": "string"}},
                                       "required": ["technique_id"], "additionalProperties": False}, fn)


def test_agent_loop_with_tool_and_structured_output():
    calls = []
    final = {"paths": [{"technique": "T1530"}], "confidence": 0.8}
    client = MockClient([
        {"stop_reason": "tool_use", "content": [
            {"type": "text", "text": "Checking."},
            {"type": "tool_use", "id": "tu1", "name": "get_technique", "input": {"technique_id": "T1530"}},
            {"type": "tool_use", "id": "tu2", "name": "missing_tool", "input": {}}]},
        {"stop_reason": "end_turn", "content": [{"type": "text", "text": json.dumps(final)}],
         "usage": {"input_tokens": 1000, "output_tokens": 200}},
    ])
    log = CostLog()
    schema = {"type": "object", "properties": {"paths": {"type": "array"}, "confidence": {"type": "number"}},
              "required": ["paths", "confidence"], "additionalProperties": False}
    res = run_agent(client, router.pick(Task.CHAIN_ATTACK), "sys", "attack", [_echo_tool(calls)],
                    task="attack", output_schema=schema, cost_log=log)
    assert res.output == final and res.turns == 2 and calls == ["T1530"]
    first = client.calls[0]
    assert first["model"] == "claude-fable-5-2" and first["output_config"]["effort"] == "high"
    assert first["output_config"]["format"]["schema"] == schema and first["tools"][0]["strict"] is True
    # both tool results go back in ONE user message; the unknown tool returns an error result
    results = client.calls[1]["messages"][2]["content"]
    assert [r["tool_use_id"] for r in results] == ["tu1", "tu2"] and results[1]["is_error"] is True
    assert len(log.entries) == 2 and log.total_usd > 0


def test_code_tools_stay_inside_repo(tmp_path):
    import pytest

    from agentsec.agents.tools import code_tools

    (tmp_path / "main.tf").write_text("a\nb\nc\n")
    read = {t.name: t for t in code_tools(tmp_path, [], [])}["read_file_lines"]
    assert read.fn("main.tf", 2, 3) == "2: b\n3: c"
    with pytest.raises(ValueError):
        read.fn("../secret.txt", 1, 1)


def test_agent_loop_stops_at_token_budget():
    client = MockClient([
        {"stop_reason": "tool_use", "content": [
            {"type": "tool_use", "id": "t", "name": "get_technique", "input": {"technique_id": "T1"}}],
         "usage": {"input_tokens": 900, "output_tokens": 200}},
        {"stop_reason": "end_turn", "content": [{"type": "text", "text": "never reached"}]},
    ])
    log = CostLog(budget_tokens=3000)
    res = run_agent(client, router.pick(Task.PARSE), "sys", "u", [_echo_tool([])], task="t", cost_log=log)
    assert res.stop_reason == "budget" and len(client.calls) == 1 and log.used_tokens == 1100


def test_budget_wrap_up_hands_in_result():
    schema = {"type": "object", "properties": {"paths": {"type": "array"}}, "required": ["paths"],
              "additionalProperties": False}
    client = MockClient([
        {"stop_reason": "tool_use", "content": [
            {"type": "tool_use", "id": "t", "name": "get_technique", "input": {"technique_id": "T1"}}],
         "usage": {"input_tokens": 900, "output_tokens": 200}},
        {"stop_reason": "tool_use", "content": [
            {"type": "tool_use", "id": "s", "name": "submit_result", "input": {"paths": ["partial"]}}]},
    ])
    client.supports_structured_output = False
    log = CostLog(budget_tokens=3000)
    res = run_agent(client, router.pick(Task.PARSE), "sys", "u", [_echo_tool([])], task="t",
                    output_schema=schema, cost_log=log)
    assert res.output == {"paths": ["partial"]} and res.stop_reason == "submitted"
    final_call = client.calls[1]
    assert [t["name"] for t in final_call["tools"]] == ["submit_result"]
    assert "TOKEN BUDGET REACHED" in json.dumps(final_call["messages"])  # (the list is shared, so search it)


def test_agent_loop_refusal():
    client = MockClient([{"stop_reason": "refusal", "content": []}])
    res = run_agent(client, router.pick(Task.REVIEW_CODE), "sys", "u", [], task="review")
    assert res.refused and res.output is None


def test_agent_budget_keeps_room_for_wrap_up():
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
              "additionalProperties": False}
    client = MockClient([
        {"stop_reason": "tool_use", "content": [
            {"type": "tool_use", "id": "t", "name": "get_technique", "input": {"technique_id": "T1"}}],
         "usage": {"input_tokens": 4000, "output_tokens": 100}},
        {"stop_reason": "tool_use", "content": [
            {"type": "tool_use", "id": "s", "name": "submit_result", "input": {"ok": True}}]},
    ])
    client.supports_structured_output = False
    res = run_agent(client, router.pick(Task.PARSE), "sys", "u", [_echo_tool([])], task="t",
                    output_schema=schema, agent_budget=12000)
    # after one 4.1k call the next estimate is 6.5k; two of those don't fit in 12k, so it wraps up
    assert res.output == {"ok": True} and len(client.calls) == 2
    assert [t["name"] for t in client.calls[1]["tools"]] == ["submit_result"]
