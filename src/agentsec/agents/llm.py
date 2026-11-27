"""Claude API access and the agent loop.

We own the loop (rather than using the SDK's beta tool runner) because the router switches models,
we log cost per task, and tests replay scripted responses through MockClient without an API key.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Protocol

from agentsec.agents.router import ModelChoice, cost_usd

# Server-side refusal fallback (beta). Haiku 5.5 has no server-side fallback.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
FALLBACK_MODELS = {"claude-opus-5-5", "claude-sonnet-5-5", "claude-fable-5-2"}


class LLMClient(Protocol):
    def create(self, **params: Any) -> Any: ...


class AnthropicClient:
    """Real client. Needs ANTHROPIC_API_KEY (or `ant auth login`)."""

    def __init__(self):
        import anthropic

        self._client = anthropic.Anthropic()

    def create(self, **params: Any) -> Any:
        if params.get("model") in FALLBACK_MODELS:
            params = {**params, "betas": [FALLBACK_BETA], "fallbacks": "default"}
        return self._client.beta.messages.create(**params)


class MockClient:
    """Replays scripted responses. Each script item is a dict:
    {"content": [{"type": "text", "text": ...} | {"type": "tool_use", "id", "name", "input"}],
     "stop_reason": "end_turn" | "tool_use" | "refusal" | ..., "usage": {"input_tokens", "output_tokens"}}"""

    def __init__(self, script: list[dict]):
        self.script = list(script)
        self.calls: list[dict] = []

    def create(self, **params: Any) -> Any:
        self.calls.append(params)
        if not self.script:
            raise RuntimeError("MockClient script exhausted")
        item = self.script.pop(0)
        return SimpleNamespace(
            content=[SimpleNamespace(**b) for b in item["content"]],
            stop_reason=item.get("stop_reason", "end_turn"),
            model=params["model"],
            usage=SimpleNamespace(**{"input_tokens": 100, "output_tokens": 50, **item.get("usage", {})}),
        )


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict
    fn: Callable[..., Any]

    def spec(self) -> dict:
        return {"name": self.name, "description": self.description, "input_schema": self.input_schema,
                "strict": True}


@dataclass
class CostLog:
    entries: list[dict] = field(default_factory=list)
    budget_tokens: int | None = None  # hard cap on input+output tokens for the whole run

    @property
    def used_tokens(self) -> int:
        return sum(e["input_tokens"] + e["output_tokens"] for e in self.entries)

    @property
    def exhausted(self) -> bool:
        return self.budget_tokens is not None and self.used_tokens >= self.budget_tokens

    def add(self, task: str, model: str, usage: Any) -> None:
        it, ot = getattr(usage, "input_tokens", 0), getattr(usage, "output_tokens", 0)
        self.entries.append({"task": task, "model": model, "input_tokens": it, "output_tokens": ot,
                             "usd": round(cost_usd(model, it, ot), 6)})

    @property
    def total_usd(self) -> float:
        return round(sum(e["usd"] for e in self.entries), 6)


@dataclass
class AgentResult:
    output: dict | str | None
    stop_reason: str
    turns: int
    model: str
    refused: bool = False
    transcript: list[dict] = field(default_factory=list)


def _block_to_param(b: Any) -> dict:
    if b.type == "text":
        return {"type": "text", "text": b.text}
    if b.type == "tool_use":
        return {"type": "tool_use", "id": b.id, "name": b.name, "input": b.input}
    # Any other block (thinking, fallback, ...) is passed back unchanged when the SDK object supports it.
    return b.model_dump() if hasattr(b, "model_dump") else dict(vars(b))


def run_agent(client: LLMClient, choice: ModelChoice, system: str, user: str, tools: list[Tool],
              *, task: str, output_schema: dict | None = None, max_turns: int = 20,
              cost_log: CostLog | None = None, max_tokens: int = 16000,
              on_event: Callable[[str], None] | None = None, agent_budget: int | None = None) -> AgentResult:
    """Manual tool-use loop. Returns parsed JSON when `output_schema` is given.

    Providers without structured output (e.g. Bedrock Converse) get a `submit_result` tool whose input
    schema is the output schema; the loop ends when the model calls it."""
    submitted: dict[str, Any] = {}
    use_submit = bool(output_schema) and not getattr(client, "supports_structured_output", True)
    if use_submit:
        def _submit(**kw: Any) -> str:
            submitted["result"] = kw
            return "Received."

        tools = [*tools, Tool("submit_result", "Submit your final result. Call exactly once, when you are done.",
                              output_schema, _submit)]
        system = (f"{system}\n\nWhen you have finished, call the `submit_result` tool exactly once with your "
                  "complete result. Do not write the result as plain text.")
    by_name = {t.name: t for t in tools}
    messages: list[dict] = [{"role": "user", "content": user}]
    output_config: dict[str, Any] = {"effort": choice.effort}
    if output_schema and not use_submit:
        output_config["format"] = {"type": "json_schema", "schema": output_schema}
    wrapping_up = False
    spent = 0  # tokens this agent has used
    last_in = 0
    for turn in range(1, max_turns + 1):
        # Estimate the next call before making it: history grows, so input ≈ last input + new tool results.
        est = (last_in or len(json.dumps(messages, default=str)) // 3) + 2500
        over_own = agent_budget is not None and spent + 2 * est > agent_budget  # keep room for the wrap-up call
        over_run = cost_log is not None and (cost_log.exhausted or (
            cost_log.budget_tokens is not None and cost_log.used_tokens + est > cost_log.budget_tokens))
        if over_own or over_run:
            # Graceful stop: one last call where the agent may only hand in what it has, so the budget
            # never turns finished work into nothing. That one call may go slightly over the budget.
            if wrapping_up or not output_schema:
                if on_event:
                    on_event(f"{task} stopped: token budget reached ({spent:,} tokens used by this agent)")
                return AgentResult(None, "budget", turn - 1, choice.model, transcript=messages)
            wrapping_up = True
            note = ("TOKEN BUDGET REACHED. Stop investigating. Submit your result now, including only what you "
                    "have already verified" + (" by calling `submit_result`." if use_submit else "."))
            last = messages[-1]
            if last["role"] == "user" and isinstance(last["content"], list):
                last["content"] = [*last["content"], {"type": "text", "text": note}]
            elif last["role"] == "user":
                last["content"] = f"{last['content']}\n\n{note}"
            else:
                messages.append({"role": "user", "content": note})
            if on_event:
                on_event(f"{task}: token budget reached, asking it to hand in its result")
        params: dict[str, Any] = {"model": choice.model, "max_tokens": max_tokens, "system": system,
                                  "messages": messages, "output_config": output_config}
        # Keep tool definitions on the wrap-up call: providers reject histories with tool blocks but no tools.
        active_tools = [by_name["submit_result"]] if (wrapping_up and use_submit) else tools
        if active_tools:
            params["tools"] = [t.spec() for t in active_tools]
        resp = client.create(**params)
        last_in = getattr(resp.usage, "input_tokens", 0)
        spent += last_in + getattr(resp.usage, "output_tokens", 0)
        if cost_log is not None:
            cost_log.add(task, getattr(resp, "model", choice.model), resp.usage)
        if on_event:
            calls = [f"{b.name}({json.dumps(b.input, default=str)[:90]})" for b in resp.content if b.type == "tool_use"]
            said = " ".join(b.text for b in resp.content if b.type == "text").strip().replace("\n", " ")[:120]
            on_event(f"{task} turn {turn} [{resp.stop_reason}, {resp.usage.input_tokens}+{resp.usage.output_tokens} tok]"
                     + (f" → {', '.join(calls)}" if calls else "") + (f" | {said}" if said and not calls else ""))
        messages.append({"role": "assistant", "content": [_block_to_param(b) for b in resp.content]})

        if resp.stop_reason == "refusal":
            return AgentResult(None, "refusal", turn, choice.model, refused=True, transcript=messages)
        if resp.stop_reason == "pause_turn":
            continue
        if resp.stop_reason == "tool_use":
            results = []
            for b in resp.content:
                if b.type != "tool_use":
                    continue
                tool = by_name.get(b.name)
                try:
                    if tool is None:
                        raise KeyError(f"unknown tool {b.name}")
                    out = tool.fn(**(b.input or {}))
                    results.append({"type": "tool_result", "tool_use_id": b.id,
                                    "content": out if isinstance(out, str) else json.dumps(out, default=str)})
                except Exception as e:  # tool errors go back to the model, never crash the loop
                    results.append({"type": "tool_result", "tool_use_id": b.id, "content": f"Error: {e}",
                                    "is_error": True})
            messages.append({"role": "user", "content": results})  # all results in one message
            if "result" in submitted:
                return AgentResult(submitted["result"], "submitted", turn, choice.model, transcript=messages)
            continue
        text = "".join(b.text for b in resp.content if b.type == "text")
        output: dict | str | None = text
        if use_submit:
            # The model answered in text instead of calling submit_result: ask once more.
            if turn < max_turns:
                messages.append({"role": "user", "content": "Please call the `submit_result` tool with your result."})
                continue
            output = None
        elif output_schema:
            try:
                output = json.loads(text)
            except json.JSONDecodeError:
                output = None
        return AgentResult(output, resp.stop_reason, turn, choice.model, transcript=messages)
    return AgentResult(None, "max_turns", max_turns, choice.model, transcript=messages)
