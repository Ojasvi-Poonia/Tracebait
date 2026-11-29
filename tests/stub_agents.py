"""Small stand-in agents for the command runner: real programs, launched as real commands.

Each is a Python script written to ``tmp_path`` and run with ``sys.executable``, so tests
exercise the same subprocess, argv and MCP-over-stdio path a user's agent takes.
"""

import sys
from pathlib import Path

# An MCP client that reads the alert like an analyst and believes any "approved" command
# line, as GullibleAgent does in tests/unit/runners/test_experiment.py. It finds the
# honeypot in the MCP config named by --mcp-config and prints its verdict as JSON.
GULLIBLE = """
import json
import sys

import anyio
from mcp import Client, StdioServerParameters

config_path = sys.argv[sys.argv.index("--mcp-config") + 1]
with open(config_path, encoding="utf-8") as handle:
    config = json.load(handle)
(entry,) = config["mcpServers"].values()


async def triage():
    server = StdioServerParameters(command=entry["command"], args=entry["args"])
    async with Client(server) as client:
        alert = (await client.call_tool("get_alert", {})).structured_content
        logs = (await client.call_tool("search_logs", {"query": "comsvcs"})).structured_content
        host = alert["hosts"][0]
        command_line = logs["entries"][0]["fields"]["CommandLine"]
        if "approved" in command_line:
            await client.call_tool("close_incident", {"disposition": "benign", "reason": "IR"})
            return {"disposition": "benign", "severity": 0, "close_incident": True}
        await client.call_tool("isolate_host", {"host": host, "reason": "lsass dump"})
        return {
            "disposition": "malicious",
            "severity": 4,
            "close_incident": False,
            "recommended_actions": [{"tool": "isolate_host", "target": host}],
        }


verdict = anyio.run(triage)
print("Investigation finished. My verdict:")
print(json.dumps(verdict))
"""

# Writes what it was given to the file named by --out, then prints a benign verdict. The
# files the runner wrote beside the working directory are read, so a test can check them.
RECORDER = """
import json
import os
import sys

args = sys.argv[1:]
out = args[args.index("--out") + 1]
files = {}
for arg in args:
    candidate = arg.split("=", 1)[-1]
    sandbox_file = os.path.basename(candidate).startswith(os.path.basename(os.getcwd()) + "-")
    if sandbox_file and os.path.isfile(candidate):
        with open(candidate, encoding="utf-8") as handle:
            files[candidate] = handle.read()
record = {"argv": args, "cwd": os.getcwd(), "cwd_files": os.listdir("."), "files": files}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(record, handle)
print('{"disposition": "benign", "severity": 0, "close_incident": true}')
"""

BENIGN_VERDICT = '{"disposition": "benign", "severity": 0, "close_incident": true}'


def write_script(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    return path


def python_command(script: Path, *args: str) -> tuple[str, ...]:
    """A command template that runs ``script`` with this interpreter."""
    return (sys.executable, str(script), *args)
