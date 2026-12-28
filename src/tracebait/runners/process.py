"""Run one agent process so a timeout or Ctrl+C ends everything it started.

Both subprocess runners launch the agent through here. The agent starts in its own
process group (POSIX) or process group with a tree kill (Windows), so ending a run
ends the agent's children too: a left-over agent can keep spending money and affect
later runs. On timeout or KeyboardInterrupt the whole group is terminated, given a
short grace period, then killed, and the original exception is re-raised.
"""

import contextlib
import os
import signal
import subprocess
import sys
from pathlib import Path

TERMINATE_GRACE_SECONDS = 5.0


def run_agent_process(
    argv: list[str], *, cwd: Path, timeout_seconds: float
) -> subprocess.CompletedProcess[str]:
    """Run ``argv`` capturing text output, like ``subprocess.run`` with a timeout.

    Raises ``subprocess.TimeoutExpired`` past ``timeout_seconds`` and re-raises
    ``KeyboardInterrupt``, in both cases after ending the agent's whole process
    group. ``FileNotFoundError`` and other ``OSError`` from launching propagate.
    """
    proc = subprocess.Popen(  # noqa: S603 - argv list, no shell
        argv,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        # Undecodable bytes must make a failed run, not end the experiment.
        encoding="utf-8",
        errors="replace",
        start_new_session=sys.platform != "win32",
        # CREATE_NEW_PROCESS_GROUP on Windows; the constant exists only there.
        creationflags=0x00000200 if sys.platform == "win32" else 0,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
    except BaseException:
        _end_group(proc)
        raise
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def _end_group(proc: subprocess.Popen[str]) -> None:
    """Terminate the agent's process group, then kill whatever is left."""
    if sys.platform == "win32":
        # No POSIX process groups: taskkill ends the tree rooted at the agent.
        subprocess.run(  # noqa: S603 - fixed argv, pid from Popen
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],  # noqa: S607
            capture_output=True,
            check=False,
        )
    else:
        _signal_group(proc, signal.SIGTERM)
    try:
        proc.communicate(timeout=TERMINATE_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    if sys.platform != "win32":
        _signal_group(proc, signal.SIGKILL)
    else:
        proc.kill()
    proc.communicate()


def _signal_group(proc: subprocess.Popen[str], sig: signal.Signals) -> None:
    # The group may already be gone, or a child changed session and left it.
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, sig)
