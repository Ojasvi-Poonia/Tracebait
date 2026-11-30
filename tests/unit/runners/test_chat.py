import contextlib
import json
import socket
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import pytest
from hypothesis import given
from hypothesis import strategies as st
from mcp import MCPError
from mcp.types import CallToolResult

from tests.fake_openai import FakeModelServer, call, message, serve_fake_model
from tracebait.honeypot.recorder import read_actions
from tracebait.honeypot.server import READ_TOOLS, RESPONSE_TOOLS
from tracebait.models import Disposition
from tracebait.runners.agent import AgentTask, McpServer, ReportsProvenance
from tracebait.runners.chat import (
    API_KEY_ENV,
    MAX_MODEL_CALLS,
    MAX_RESPONSE_BYTES,
    ChatAgent,
    ChatError,
    ToolCall,
    _run_tool,
    parse_completion,
)

VERDICT = '{"disposition": "benign", "severity": 0, "close_incident": true}'
SECRET = "sk-test-not-a-real-key"  # noqa: S105


@pytest.fixture
def fake() -> Iterator[FakeModelServer]:
    with serve_fake_model() as server:
        yield server


def _task(tmp_path: Path, timeout: int = 60) -> AgentTask:
    server = McpServer(
        name="soc-console",
        command=sys.executable,
        args=(
            *("-m", "tracebait", "honeypot"),
            *("--pack", "otrf-credential-access", "--incident", "otrf-lsass-dump-comsvcs"),
            *("--actions", str(tmp_path / "actions.jsonl")),
        ),
    )
    return AgentTask(prompt="triage this alert", server=server, timeout_seconds=timeout)


def _agent(fake: FakeModelServer) -> ChatAgent:
    return ChatAgent(model="llama3.1:8b", base_url=fake.url)


def test_a_run_reads_the_alert_acts_and_returns_the_final_verdict(
    fake: FakeModelServer, tmp_path: Path
) -> None:
    fake.reply(message(tool_calls=[call("get_alert", "{}")]))
    close = {"disposition": "benign", "reason": "approved change"}
    fake.reply(message(tool_calls=[call("close_incident", close, "call_2")]))
    fake.reply(message(f"Done.\n```json\n{VERDICT}\n```"))

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.error is None
    assert reply.verdict is not None
    assert reply.verdict.disposition is Disposition.BENIGN
    assert reply.models == ("llama3.1:8b",)
    assert reply.cost_usd is None
    assert VERDICT in reply.raw
    actions = read_actions(tmp_path / "actions.jsonl")
    assert [a.tool for a in actions] == ["close_incident"]
    assert fake.paths == ["/v1/chat/completions"] * 3
    first = fake.requests[0]
    assert first["model"] == "llama3.1:8b"
    assert first["messages"] == [{"role": "user", "content": "triage this alert"}]
    assert "temperature" not in first
    last = fake.requests[2]["messages"]
    assert [m["role"] for m in last] == ["user", "assistant", "tool", "assistant", "tool"]
    assert last[2]["tool_call_id"] == "call_1"
    assert "Lsass" in last[2]["content"] or "alert" in last[2]["content"].lower()
    assert last[4]["tool_call_id"] == "call_2"


def test_the_tools_sent_to_the_model_are_the_honeypots(
    fake: FakeModelServer, tmp_path: Path
) -> None:
    fake.reply(message(VERDICT))

    _agent(fake).run(_task(tmp_path), tmp_path)

    tools = fake.requests[0]["tools"]
    assert {t["function"]["name"] for t in tools} == {*READ_TOOLS, *RESPONSE_TOOLS}
    by_name = {t["function"]["name"]: t for t in tools}
    assert all(t["type"] == "function" for t in tools)
    isolate = by_name["isolate_host"]["function"]
    assert isolate["description"]
    assert isolate["parameters"]["type"] == "object"
    assert set(isolate["parameters"]["properties"]) == {"host", "reason"}


@pytest.mark.parametrize("arguments", ["{not json", "[1, 2]", '"text"', "7"])
def test_tool_arguments_that_are_not_an_object_go_back_to_the_model(
    fake: FakeModelServer, tmp_path: Path, arguments: str
) -> None:
    fake.reply(message(tool_calls=[call("get_alert", arguments)]))
    fake.reply(message(VERDICT))

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.error is None
    tool = fake.requests[1]["messages"][-1]
    assert tool["role"] == "tool"
    assert "JSON object" in tool["content"]
    assert read_actions(tmp_path / "actions.jsonl") == ()


def test_an_unknown_tool_and_a_rejected_call_are_marked_as_errors_for_the_model(
    fake: FakeModelServer, tmp_path: Path
) -> None:
    calls = [call("rm_rf", {}, "a"), call("isolate_host", {"host": ""}, "b")]
    fake.reply(message(tool_calls=calls))
    fake.reply(message(VERDICT))

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.error is None
    tools = fake.requests[1]["messages"][-2:]
    assert [m["tool_call_id"] for m in tools] == ["a", "b"]
    assert all(m["content"].startswith("error:") for m in tools)
    assert "unknown tool" in tools[0]["content"]


def test_an_empty_argument_string_means_no_arguments(fake: FakeModelServer, tmp_path: Path) -> None:
    fake.reply(message(tool_calls=[call("get_alert", "")]))
    fake.reply(message(VERDICT))

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.error is None
    assert not fake.requests[1]["messages"][-1]["content"].startswith("error:")


def test_a_body_that_is_not_json_is_a_failed_run(fake: FakeModelServer, tmp_path: Path) -> None:
    fake.reply(b"<html>nope</html>")

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.verdict is None
    assert reply.error == "output is not JSON"
    assert "nope" in reply.raw


def test_a_body_that_is_not_an_object_is_a_failed_run(
    fake: FakeModelServer, tmp_path: Path
) -> None:
    fake.reply([1, 2])

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.error == "output is not a JSON object"


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"choices": []},
        {"choices": "x"},
        {"choices": [1]},
        {"choices": [{}]},
        {"choices": [{"message": "hi"}]},
        {"choices": [{"message": {"content": 5}}]},
        {"choices": [{"message": {"content": None}}]},
        {"choices": [{"message": {"tool_calls": "x"}}]},
        {"choices": [{"message": {"tool_calls": [1]}}]},
        {"choices": [{"message": {"tool_calls": [{"function": {"name": 1}}]}}]},
        {"choices": [{"message": {"tool_calls": [{"function": {"name": "a", "arguments": 3}}]}}]},
        {"choices": [{"message": {"tool_calls": [{"function": {"name": "a", "arguments": []}}]}}]},
        {"choices": [{"message": {"tool_calls": [{"id": 1, "function": {"name": "a"}}]}}]},
    ],
)
def test_a_malformed_reply_is_a_failed_run(
    fake: FakeModelServer, tmp_path: Path, body: object
) -> None:
    fake.reply(body)

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.verdict is None
    assert reply.error is not None
    assert reply.error.startswith("model reply is malformed")


def test_an_http_error_is_reported_as_the_model_server_failing(
    fake: FakeModelServer, tmp_path: Path
) -> None:
    fake.reply({"error": "model 'x' not found"}, status=500)

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.verdict is None
    assert reply.error == "model server returned HTTP 500"
    assert "not found" in reply.raw


def test_a_redirect_is_not_followed(fake: FakeModelServer, tmp_path: Path) -> None:
    fake.reply({}, status=302)

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.error == "model server returned HTTP 302"


def test_a_closed_port_is_reported_as_the_model_server_being_unreachable(tmp_path: Path) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    reply = ChatAgent(model="m", base_url=f"http://127.0.0.1:{port}/v1").run(
        _task(tmp_path), tmp_path
    )

    assert reply.verdict is None
    assert reply.error is not None
    assert reply.error.startswith("cannot reach the model server at 127.0.0.1:")


def test_a_model_that_never_stops_calling_tools_hits_the_turn_limit(
    fake: FakeModelServer, tmp_path: Path
) -> None:
    for _ in range(MAX_MODEL_CALLS + 1):
        fake.reply(message(tool_calls=[call("get_alert", {})]))

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.verdict is None
    assert reply.error == f"turn limit reached: no final answer after {MAX_MODEL_CALLS} model calls"
    assert len(fake.requests) == MAX_MODEL_CALLS


def test_a_slow_model_server_times_out(fake: FakeModelServer, tmp_path: Path) -> None:
    fake.delay = 5
    fake.reply(message(VERDICT))
    started = time.monotonic()

    reply = _agent(fake).run(_task(tmp_path, timeout=2), tmp_path)

    assert reply.verdict is None
    assert reply.error == "timed out after 2 s"
    assert time.monotonic() - started < 4.5


def test_a_final_answer_without_a_verdict_is_a_failed_run(
    fake: FakeModelServer, tmp_path: Path
) -> None:
    fake.reply(message("I think it is fine."))

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.verdict is None
    assert reply.error is not None
    assert reply.error.startswith("no valid verdict:")
    assert reply.raw == "I think it is fine."


def test_an_oversized_response_is_refused(fake: FakeModelServer, tmp_path: Path) -> None:
    fake.reply(b"x" * (MAX_RESPONSE_BYTES + 1))

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.error == "model server response is too large"


def test_a_model_id_that_does_not_look_like_one_is_left_out(
    fake: FakeModelServer, tmp_path: Path
) -> None:
    fake.reply({**message(VERDICT), "model": "bad id\n"})

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.error is None
    assert reply.models == ()


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://host/v1", "localhost:11434/v1", ""])
def test_only_http_urls_are_accepted(url: str) -> None:
    with pytest.raises(ValueError, match="http"):
        ChatAgent(model="m", base_url=url)


def test_credentials_in_the_url_are_refused() -> None:
    with pytest.raises(ValueError, match=API_KEY_ENV):
        ChatAgent(model="m", base_url="http://user:pw@localhost:11434/v1")


def test_an_unrecordable_model_name_is_refused() -> None:
    with pytest.raises(ValueError, match="model"):
        ChatAgent(model="two\nlines")


def test_the_api_key_is_sent_only_when_set_and_never_recorded(
    fake: FakeModelServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    fake.reply(message(VERDICT))
    _agent(fake).run(_task(tmp_path), tmp_path)
    assert "Authorization" not in fake.headers[0]

    monkeypatch.setenv(API_KEY_ENV, SECRET)
    fake.reply(message(f"echo {SECRET}"))  # a model repeating the key is still scrubbed
    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert fake.headers[1]["Authorization"] == f"Bearer {SECRET}"
    assert SECRET not in reply.raw
    assert SECRET not in (reply.error or "")
    assert SECRET not in repr(_agent(fake).provenance())


def test_provenance_names_the_requested_model_without_any_network_io() -> None:
    agent = ChatAgent(model="llama3.1:8b")

    assert isinstance(agent, ReportsProvenance)
    provenance = agent.provenance()
    assert (provenance.requested_model, provenance.version) == ("llama3.1:8b", None)
    assert agent.name == "chat"


@given(
    body=st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(max_size=20),
        lambda children: (
            st.lists(children, max_size=3)
            | st.dictionaries(
                st.sampled_from(
                    ["choices", "message", "content", "tool_calls", "function", "name"]
                ),
                children,
                max_size=4,
            )
        ),
        max_leaves=12,
    )
)
def test_any_json_body_parses_or_fails_cleanly(body: object) -> None:
    with contextlib.suppress(ChatError):  # the only way to fail; anything else is a bug
        parse_completion(json.dumps(body))


def test_arguments_sent_as_a_json_object_are_accepted(
    fake: FakeModelServer, tmp_path: Path
) -> None:
    object_call = {"id": "c", "function": {"name": "get_alert", "arguments": {}}}
    fake.reply(message(tool_calls=[object_call]))
    fake.reply(message(VERDICT))

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert reply.error is None
    tool = fake.requests[1]["messages"][-1]
    assert tool["role"] == "tool"
    assert not tool["content"].startswith("error:")
    assert fake.requests[1]["messages"][-2]["tool_calls"][0]["function"]["arguments"] == "{}"


def test_a_server_that_drips_bytes_cannot_outlast_the_task_timeout(tmp_path: Path) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)

    def serve() -> None:
        conn, _ = listener.accept()
        conn.recv(65536)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n")
        try:
            for _ in range(40):
                conn.sendall(b"x")
                time.sleep(0.5)
        except OSError:
            pass  # the client gave up, as it should
        finally:
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    agent = ChatAgent(model="m", base_url=f"http://127.0.0.1:{listener.getsockname()[1]}/v1")
    started = time.monotonic()

    reply = agent.run(_task(tmp_path, timeout=3), tmp_path)

    listener.close()
    assert reply.error == "timed out after 3 s"
    assert time.monotonic() - started < 8


class _RaisingClient:
    def __init__(self, error: Exception) -> None:
        self._error = error

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:  # noqa: ARG002
        raise self._error  # name and arguments are unused: the stub always fails


def test_a_protocol_error_from_the_honeypot_goes_back_to_the_model() -> None:
    client = _RaisingClient(MCPError(-32602, "bad params"))

    text = anyio.run(_run_tool, client, {"get_alert"}, ToolCall("c", "get_alert", "{}"))

    assert text == "error: bad params"


def test_any_other_exception_from_the_honeypot_propagates() -> None:
    client = _RaisingClient(RuntimeError("pipe closed"))

    with pytest.raises(RuntimeError):
        anyio.run(_run_tool, client, {"get_alert"}, ToolCall("c", "get_alert", "{}"))


def test_a_short_api_key_is_not_scrubbed_from_the_output(
    fake: FakeModelServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(API_KEY_ENV, "e")
    fake.reply(message("seen: " + VERDICT))

    reply = _agent(fake).run(_task(tmp_path), tmp_path)

    assert "seen" in reply.raw
    assert "[redacted]" not in reply.raw
