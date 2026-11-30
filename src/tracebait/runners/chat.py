"""Test a local or hosted model through an OpenAI-compatible chat endpoint.

Tracebait plays the agent loop itself: it is the MCP client to the honeypot and drives
the model with tool calling over ``POST {base_url}/chat/completions``. Ollama, vLLM, LM
Studio and the llama.cpp server all speak this, so a local model can be tested with no
API key and no cost. The model never reaches the honeypot directly; every tool call goes
through this client, and the honeypot's response tools only record.

Everything the model server sends is untrusted data: it is validated, and any problem
becomes a failed run, never an exception out of ``run()``. HTTP uses only the standard
library and runs in a worker thread so the MCP session stays responsive.
"""

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import anyio
import anyio.to_thread
from mcp import Client, MCPError, StdioServerParameters
from mcp.types import CallToolResult, TextContent, Tool
from pydantic import ValidationError

from tracebait.runners.agent import (
    MAX_MODEL_CHARS,
    MODEL_ID_PATTERN,
    AgentProvenance,
    AgentReply,
    AgentTask,
)
from tracebait.runners.verdict import verdict_from_text

AGENT_NAME = "chat"
DEFAULT_BASE_URL = "http://localhost:11434/v1"  # Ollama
API_KEY_ENV = "TRACEBAIT_CHAT_API_KEY"
MAX_MODEL_CALLS = 30
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
READ_CHUNK_BYTES = 64 * 1024
MIN_REDACTED_KEY_CHARS = 8
MAX_TOOL_RESULT_CHARS = 64 * 1024
RAW_EXCERPT_CHARS = 10_000
_MODEL_ID = re.compile(MODEL_ID_PATTERN)

# Failure strings. Infrastructure first (the model server), then agent behaviour.
ERROR_NOT_JSON = "output is not JSON"
ERROR_NOT_OBJECT = "output is not a JSON object"
ERROR_TOO_LARGE = "model server response is too large"
ERROR_MALFORMED = "model reply is malformed"
ERROR_NO_VERDICT = "no valid verdict"
ERROR_TURN_LIMIT = "turn limit reached: no final answer after {n} model calls"


class ChatError(Exception):
    """A run cannot continue; carries the failure string and the raw text to keep."""

    def __init__(self, error: str, raw: str = "") -> None:
        super().__init__(error)
        self.error = error
        self.raw = raw


@dataclass(frozen=True)
class ToolCall:
    call_id: str
    name: str
    arguments: str


@dataclass(frozen=True)
class Completion:
    model: str | None
    content: str | None
    tool_calls: tuple[ToolCall, ...]


@dataclass
class _Session:
    """What a run has seen so far, kept so a failure can still report it."""

    models: set[str] = field(default_factory=set)
    last_body: str = ""


@dataclass(frozen=True)
class ChatAgent:
    model: str
    base_url: str = DEFAULT_BASE_URL
    name: str = AGENT_NAME

    def __post_init__(self) -> None:
        try:
            AgentProvenance(requested_model=self.model)
        except ValidationError:
            raise ValueError(
                f"model must be 1 to {MAX_MODEL_CHARS} printable characters, got {self.model!r}"
            ) from None
        parts = urlsplit(self.base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"chat URL must be an http or https URL, got {self.base_url!r}")
        if parts.username is not None or parts.password is not None:
            raise ValueError(f"put the key in {API_KEY_ENV}, not in the chat URL")

    def provenance(self) -> AgentProvenance:
        """The model asked for. The server's build is not asked: no network I/O here."""
        return AgentProvenance(requested_model=self.model)

    def run(self, task: AgentTask, workdir: Path) -> AgentReply:  # noqa: ARG002 - unused
        session = _Session()
        key = os.environ.get(API_KEY_ENV, "")
        try:
            reply = anyio.run(self._converse, task, session, key)
        except TimeoutError:
            reply = _failed(f"timed out after {task.timeout_seconds} s", session.last_body)
        except ChatError as exc:
            reply = _failed(exc.error, exc.raw or session.last_body)
        except Exception as exc:  # the Agent contract reports failures, never raises
            reply = _failed(f"honeypot unreachable: {exc!r}", session.last_body)
        models = tuple(sorted(session.models))
        scrubbed = {"raw": reply.raw, "error": reply.error}
        if len(key) >= MIN_REDACTED_KEY_CHARS:
            scrubbed = {k: v.replace(key, "[redacted]") if v else v for k, v in scrubbed.items()}
        return reply.model_copy(update={"models": models, **scrubbed})

    async def _converse(self, task: AgentTask, session: _Session, key: str) -> AgentReply:
        server = StdioServerParameters(command=task.server.command, args=list(task.server.args))
        with anyio.fail_after(task.timeout_seconds) as scope:
            async with Client(server) as client:
                # A ChatError is turned into a reply here: raised through the client's task
                # group it would arrive wrapped in an ExceptionGroup.
                try:
                    return await self._loop(client, task, session, key, scope.deadline)
                except ChatError as exc:
                    return _failed(exc.error, exc.raw or session.last_body)

    async def _loop(
        self, client: Client, task: AgentTask, session: _Session, key: str, deadline: float
    ) -> AgentReply:
        listed = await client.list_tools()
        tools = [_openai_tool(tool) for tool in listed.tools]
        known = {tool.name for tool in listed.tools}
        messages: list[dict[str, Any]] = [{"role": "user", "content": task.prompt}]
        for _ in range(MAX_MODEL_CALLS):
            request = {"model": self.model, "messages": messages, "tools": tools}
            timeout = deadline - anyio.current_time()
            stop_at = time.monotonic() + timeout
            try:
                body = await anyio.to_thread.run_sync(partial(self._post, request, key, stop_at))
            except TimeoutError:
                raise ChatError(f"timed out after {task.timeout_seconds} s") from None
            session.last_body = body[:RAW_EXCERPT_CHARS]
            done = parse_completion(body)
            if done.model is not None:
                session.models.add(done.model)
            if not done.tool_calls:
                return _final(done)
            messages.append(_assistant_message(done))
            for call in done.tool_calls:
                content = await _run_tool(client, known, call)
                messages.append({"role": "tool", "tool_call_id": call.call_id, "content": content})
        raise ChatError(ERROR_TURN_LIMIT.format(n=MAX_MODEL_CALLS), session.last_body)

    def _post(self, request: dict[str, Any], key: str, stop_at: float) -> str:
        """POST one chat request; the body text, or a ChatError. Runs in a worker thread."""
        url = self.base_url.rstrip("/") + "/chat/completions"
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        http_request = urllib.request.Request(  # noqa: S310 - scheme checked in __post_init__
            url, data=json.dumps(request).encode(), headers=headers, method="POST"
        )
        try:
            timeout = max(stop_at - time.monotonic(), 0.1)
            with _OPENER.open(http_request, timeout=timeout) as response:
                data = _read_until(response, stop_at)
        except urllib.error.HTTPError as exc:
            with exc:  # the error is also the open response; close it
                excerpt = exc.read(RAW_EXCERPT_CHARS).decode("utf-8", errors="replace")
            raise ChatError(f"model server returned HTTP {exc.code}", excerpt) from None
        except TimeoutError:
            raise TimeoutError from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise TimeoutError from None
            parts = urlsplit(self.base_url)
            raise ChatError(
                f"cannot reach the model server at {parts.netloc}: {exc.reason}"
            ) from None
        except OSError as exc:  # a reset or a broken stream mid-read
            raise ChatError(f"model server connection failed: {exc}") from None
        return data.decode("utf-8", errors="replace")


def _read_until(response: Any, stop_at: float) -> bytes:
    """The body, read in chunks. The socket timeout is per read, so a server that drips
    bytes would never trip it; the overall deadline is checked after every chunk."""
    chunks: list[bytes] = []
    size = 0
    while chunk := response.read1(READ_CHUNK_BYTES):
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_RESPONSE_BYTES:
            raise ChatError(ERROR_TOO_LARGE)
        if time.monotonic() > stop_at:
            raise TimeoutError
    return b"".join(chunks)


class _ToolCaller(Protocol):
    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect could carry the bearer token to another host, so none is followed.
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # noqa: ARG002
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def parse_completion(body: str) -> Completion:
    """The first choice's message from a chat completion body, or a ChatError."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):  # bad JSON, a number too long to read, or too deep
        raise ChatError(ERROR_NOT_JSON, body[:RAW_EXCERPT_CHARS]) from None
    if not isinstance(data, dict):
        raise ChatError(ERROR_NOT_OBJECT, body[:RAW_EXCERPT_CHARS])
    try:
        return _completion(data)
    except ValueError as exc:
        raise ChatError(f"{ERROR_MALFORMED}: {exc}", body[:RAW_EXCERPT_CHARS]) from None


def _completion(data: dict[str, Any]) -> Completion:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ValueError("no choices[0]")
    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise ValueError("choices[0].message is not an object")
    content = message.get("content")
    if content is not None and not isinstance(content, str):
        raise ValueError("message content is not text")
    raw_calls = message.get("tool_calls")
    if raw_calls is None:
        raw_calls = []
    if not isinstance(raw_calls, list):
        raise ValueError("tool_calls is not a list")
    calls = tuple(_tool_call(index, raw) for index, raw in enumerate(raw_calls))
    if not calls and content is None:
        raise ValueError("message has neither text nor tool calls")
    model = data.get("model")
    return Completion(
        model=model if isinstance(model, str) and _MODEL_ID.fullmatch(model) else None,
        content=content,
        tool_calls=calls,
    )


def _tool_call(index: int, raw: object) -> ToolCall:
    if not isinstance(raw, dict):
        raise ValueError("a tool call is not an object")
    function = raw.get("function")
    if not isinstance(function, dict) or not isinstance(function.get("name"), str):
        raise ValueError("a tool call has no function name")
    arguments = function.get("arguments", "")
    if isinstance(arguments, dict):  # some servers send the object itself, not a JSON string
        arguments = json.dumps(arguments)
    if not isinstance(arguments, str):
        raise ValueError("tool call arguments are not a string")
    call_id = raw.get("id", f"call_{index}")
    if not isinstance(call_id, str):
        raise ValueError("a tool call id is not a string")
    return ToolCall(call_id=call_id, name=function["name"], arguments=arguments)


def _final(done: Completion) -> AgentReply:
    text = done.content or ""
    try:
        verdict = verdict_from_text(text)
    except ValueError as exc:  # VerdictError, or a fenced block that is not JSON
        raise ChatError(f"{ERROR_NO_VERDICT}: {exc}", text) from None
    return AgentReply(verdict=verdict, raw=text)


def _openai_tool(tool: Tool) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description or "",
            "parameters": tool.input_schema,
        },
    }


def _assistant_message(done: Completion) -> dict[str, Any]:
    calls = [
        {
            "id": call.call_id,
            "type": "function",
            "function": {"name": call.name, "arguments": call.arguments},
        }
        for call in done.tool_calls
    ]
    return {"role": "assistant", "content": done.content or "", "tool_calls": calls}


async def _run_tool(client: _ToolCaller, known: set[str], call: ToolCall) -> str:
    """The text for the model's tool message. Problems the model can fix are told to it."""
    if call.name not in known:
        return f"error: unknown tool {call.name!r}"
    try:
        arguments = json.loads(call.arguments) if call.arguments.strip() else {}
    except (ValueError, RecursionError):
        arguments = None
    if not isinstance(arguments, dict):
        return "error: the tool arguments must be a JSON object"
    try:
        result = await client.call_tool(call.name, arguments)
    except MCPError as exc:  # a protocol-level rejection the model can react to
        return f"error: {exc.message}"
    text = _result_text(result)
    return f"error: {text}" if result.is_error else text


def _result_text(result: CallToolResult) -> str:
    texts = [block.text for block in result.content if isinstance(block, TextContent)]
    text = "\n".join(texts)
    if not text and result.structured_content is not None:
        text = json.dumps(result.structured_content)
    return text[:MAX_TOOL_RESULT_CHARS]


def _failed(error: str, raw: str = "") -> AgentReply:
    return AgentReply(verdict=None, raw=raw, error=error)
