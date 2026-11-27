"""Amazon Bedrock Converse client (for non-Claude models such as Qwen3 on Bedrock).

It speaks the same interface as AnthropicClient/MockClient: `create(**params)` takes Anthropic-shaped
request params and returns an Anthropic-shaped response (content blocks, stop_reason, usage), so the
agent loop does not care which provider runs it.

Auth: a Bedrock API key in AWS_BEARER_TOKEN_BEDROCK (read by botocore), endpoint and model from .env.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from agentsec.paths import ROOT


def load_env(path: Path = ROOT / ".env") -> None:
    """Minimal .env loader. Never prints values."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_STOP = {"end_turn": "end_turn", "tool_use": "tool_use", "max_tokens": "max_tokens",
         "stop_sequence": "end_turn", "content_filtered": "refusal", "guardrail_intervened": "refusal"}


def _to_converse_content(content: Any) -> list[dict]:
    if isinstance(content, str):
        return [{"text": content}]
    out = []
    for b in content:
        t = b.get("type")
        if t == "text" and b.get("text"):
            out.append({"text": b["text"]})
        elif t == "tool_use":
            out.append({"toolUse": {"toolUseId": b["id"], "name": b["name"], "input": b.get("input") or {}}})
        elif t == "tool_result":
            text = b["content"] if isinstance(b["content"], str) else json.dumps(b["content"])
            res = {"toolUseId": b["tool_use_id"], "content": [{"text": text}]}
            if b.get("is_error"):
                res["status"] = "error"
            out.append({"toolResult": res})
    return out or [{"text": "(empty)"}]


class BedrockConverseClient:
    supports_structured_output = False  # the agent loop adds a submit_result tool instead

    def __init__(self, model_id: str | None = None, endpoint: str | None = None, region: str | None = None):
        import boto3

        load_env()
        self.model_id = model_id or os.environ["BEDROCK_LLM_MODEL_ID"]
        endpoint = endpoint or os.environ.get("Runtime_endpoint") or os.environ.get("BEDROCK_RUNTIME_ENDPOINT")
        region = region or os.environ.get("AWS_REGION") or (endpoint.split(".")[1] if endpoint else "eu-central-1")
        token = os.environ.get("AWS_BEARER_TOKEN_BEDROCK")
        if not token:
            raise RuntimeError("AWS_BEARER_TOKEN_BEDROCK is not set (put it in .env)")
        # Use the API key explicitly as a bearer token, so a local AWS profile (SSO/login) is never consulted.
        from botocore import UNSIGNED
        from botocore.config import Config

        self._client = boto3.client("bedrock-runtime", region_name=region, endpoint_url=endpoint,
                                    config=Config(signature_version=UNSIGNED, read_timeout=300,
                                                  retries={"max_attempts": 4, "mode": "adaptive"}))

        def _auth(request, **_):
            request.headers["Authorization"] = f"Bearer {token}"

        self._client.meta.events.register("before-send.bedrock-runtime.*", _auth)

    def create(self, **params: Any) -> Any:
        req: dict[str, Any] = {
            "modelId": self.model_id,
            "messages": [{"role": m["role"], "content": _to_converse_content(m["content"])}
                         for m in params["messages"]],
            "inferenceConfig": {"maxTokens": min(params.get("max_tokens", 4096), 8192), "temperature": 0.2},
        }
        if params.get("system"):
            req["system"] = [{"text": params["system"]}]
        if params.get("tools"):
            req["toolConfig"] = {"tools": [{"toolSpec": {"name": t["name"], "description": t["description"],
                                                          "inputSchema": {"json": t["input_schema"]}}}
                                           for t in params["tools"]]}
        resp = self._client.converse(**req)
        blocks = []
        for c in resp["output"]["message"]["content"]:
            if "text" in c:
                blocks.append(SimpleNamespace(type="text", text=c["text"]))
            elif "toolUse" in c:
                tu = c["toolUse"]
                blocks.append(SimpleNamespace(type="tool_use", id=tu["toolUseId"], name=tu["name"],
                                              input=tu.get("input") or {}))
        usage = resp.get("usage", {})
        return SimpleNamespace(
            content=blocks, stop_reason=_STOP.get(resp.get("stopReason"), resp.get("stopReason")),
            model=self.model_id,
            usage=SimpleNamespace(input_tokens=usage.get("inputTokens", 0), output_tokens=usage.get("outputTokens", 0)),
        )
