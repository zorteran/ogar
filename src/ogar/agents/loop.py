"""Thin agent loop over an OpenAI-compatible chat API (ADR-002).

Built for small local models: few tools, strict JSON Schema, arguments validated before the
handler runs, validation errors fed back as short tool results, a hard step limit and a
deterministic context budget.
"""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ValidationError

from ogar.llm.client import LLMClient, Message, ToolCall

MAX_TOOL_RESULT_CHARS = 6000
ELIDED = "[older tool result elided to save context]"
KEEP_RECENT_RESULTS = 3


def _tool_call_message(call: ToolCall) -> dict[str, Any]:
    """The assistant tool call we send back. ``extra_content`` is whatever the endpoint
    attached (a Gemini thought signature); the next turn is rejected without it."""
    message: dict[str, Any] = {
        "id": call.id,
        "type": "function",
        "function": {"name": call.name, "arguments": call.arguments},
    }
    if call.extra_content:
        message["extra_content"] = call.extra_content
    return message


class ToolError(Exception):
    """Raised by a tool handler; the message goes back to the model verbatim."""


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    args: type[BaseModel]
    handler: Callable[[Any], Awaitable[str]]
    terminal: bool = False

    def schema(self) -> dict[str, Any]:
        params = self.args.model_json_schema()
        params.pop("title", None)
        for prop in params.get("properties", {}).values():
            prop.pop("title", None)
        return {
            "type": "function",
            "function": {"name": self.name, "description": self.description, "parameters": params},
        }


@dataclass
class Step:
    kind: str  # llm | tool
    tool_name: str | None = None
    tool_args: dict[str, Any] | None = None
    text: str = ""
    ok: bool = True
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    duration_ms: int = 0


@dataclass
class AgentResult:
    final_text: str = ""
    terminal_tool: str | None = None
    steps: list[Step] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    stop_reason: str = "done"  # done | terminal | max_steps
    invalid_tool_calls: int = 0


Recorder = Callable[[Step], Awaitable[None]]


def estimate_tokens(messages: list[Message]) -> int:
    return sum(len(json.dumps(m, ensure_ascii=False)) for m in messages) // 3


def _shrink(messages: list[Message], budget: int) -> None:
    """Elide the oldest tool results until the conversation fits the budget."""
    tool_idx = [i for i, m in enumerate(messages) if m["role"] == "tool"]
    for i in tool_idx[: max(0, len(tool_idx) - KEEP_RECENT_RESULTS)]:
        if estimate_tokens(messages) <= budget:
            return
        messages[i] = {**messages[i], "content": ELIDED}


def _format_validation(exc: ValidationError) -> str:
    parts = [
        f"{'.'.join(str(p) for p in e['loc']) or 'arguments'}: {e['msg']}" for e in exc.errors()
    ]
    return "ERROR invalid arguments: " + "; ".join(parts[:5]) + ". Fix and call again."


async def run_agent(
    llm: LLMClient,
    *,
    model: str,
    system: str,
    user: str,
    tools: list[Tool],
    max_steps: int = 12,
    context_budget: int = 32_000,
    recorder: Recorder | None = None,
    llm_params: dict[str, Any] | None = None,
    announce_budget: bool = False,
) -> AgentResult:
    by_name = {t.name: t for t in tools}
    schemas = [t.schema() for t in tools]
    has_terminal = any(t.terminal for t in tools)
    messages: list[Message] = [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]
    result = AgentResult()

    async def note(step: Step) -> None:
        result.steps.append(step)
        if recorder is not None:
            await recorder(step)

    nudges = 0
    for step_no in range(max_steps):
        _shrink(messages, context_budget)
        started = time.monotonic()
        response = await llm.chat(model=model, messages=messages, tools=schemas, params=llm_params)
        result.prompt_tokens += response.prompt_tokens
        result.completion_tokens += response.completion_tokens
        result.cached_tokens += response.cached_tokens
        await note(
            Step(
                kind="llm",
                text=response.content or response.reasoning[:2000],
                prompt_tokens=response.prompt_tokens,
                completion_tokens=response.completion_tokens,
                cached_tokens=response.cached_tokens,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        )
        if not response.tool_calls:
            if not has_terminal or nudges >= 2:
                result.final_text = response.content
                return result
            nudges += 1
            messages.append({"role": "assistant", "content": response.content})
            messages.append(
                {
                    "role": "user",
                    "content": "Reply with a tool call. Use the finishing tool when done.",
                }
            )
            continue

        messages.append(
            {
                "role": "assistant",
                "content": response.content,
                "tool_calls": [_tool_call_message(c) for c in response.tool_calls],
            }
        )
        terminal_hit: str | None = None
        for tool_call in response.tool_calls:
            started = time.monotonic()
            tool = by_name.get(tool_call.name)
            args_dict: dict[str, Any] | None = None
            ok = False
            if tool is None:
                out = f"ERROR unknown tool {tool_call.name!r}. Available: {', '.join(by_name)}."
            else:
                try:
                    raw = json.loads(tool_call.arguments or "{}")
                    if not isinstance(raw, dict):
                        raise ValueError("arguments must be a JSON object")
                    args_dict = raw
                    parsed = tool.args.model_validate(raw)
                except ValidationError as exc:
                    out = _format_validation(exc)
                except ValueError as exc:
                    out = f"ERROR arguments are not valid JSON ({exc}). Call again with valid JSON."
                else:
                    try:
                        out = await tool.handler(parsed)
                        ok = True
                    except ToolError as exc:
                        out = f"ERROR {exc}"
            if not ok:
                result.invalid_tool_calls += 1
            if len(out) > MAX_TOOL_RESULT_CHARS:
                out = out[:MAX_TOOL_RESULT_CHARS] + "\n[truncated]"
            if announce_budget:
                # small models lose track of their budget: the program keeps count for them
                left = max_steps - step_no - 1
                out += f"\n[{left} step(s) left]" + (
                    " Record your conclusions and call the finishing tool NOW." if left <= 3 else ""
                )
            messages.append({"role": "tool", "tool_call_id": tool_call.id, "content": out})
            await note(
                Step(
                    kind="tool",
                    tool_name=tool_call.name,
                    tool_args=args_dict,
                    text=out,
                    ok=ok,
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
            )
            if ok and tool is not None and tool.terminal:
                terminal_hit = tool.name
        if terminal_hit:
            result.terminal_tool = terminal_hit
            result.stop_reason = "terminal"
            return result
    result.stop_reason = "max_steps"
    return result
