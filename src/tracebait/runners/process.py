"""Bound the output of agent subprocesses."""

import subprocess
import time
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Lock, Thread
from typing import IO

MAX_OUTPUT_BYTES = 8 * 1024 * 1024
READ_CHUNK_BYTES = 64 * 1024
ERROR_TOO_LARGE = "agent output exceeded {limit} bytes (stdout and stderr combined)"


class OutputTooLarge(subprocess.SubprocessError):
    """The agent exceeded the per-run output limit."""


def _text(data: bytearray) -> str:
    # Match subprocess.run's UTF-8 replacement and universal newlines, even across chunks.
    return data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def run_bounded(
    argv: list[str], *, timeout: int, cwd: Path | None = None, stdin: int | None = None
) -> subprocess.CompletedProcess[str]:
    """Drain both pipes concurrently under one byte limit and one wall-clock timeout."""
    stdout, stderr = bytearray(), bytearray()
    lock = Lock()
    done: SimpleQueue[Exception | None] = SimpleQueue()

    def drain(pipe: IO[bytes], output: bytearray) -> None:
        try:
            while chunk := pipe.read(READ_CHUNK_BYTES):
                with lock:
                    if len(stdout) + len(stderr) + len(chunk) > MAX_OUTPUT_BYTES:
                        raise OutputTooLarge(ERROR_TOO_LARGE.format(limit=MAX_OUTPUT_BYTES))
                    output.extend(chunk)
        except Exception as exc:
            done.put(exc)
        else:
            done.put(None)

    # Unbuffered reads return available bytes even if the agent pauses mid-chunk.
    # Windows cannot select() on pipes, so give each stream its own reader.
    with subprocess.Popen(  # noqa: S603 - argv list, no shell
        argv, cwd=cwd, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0
    ) as proc:
        deadline = time.monotonic() + timeout
        try:
            for pipe, output in ((proc.stdout, stdout), (proc.stderr, stderr)):
                Thread(target=drain, args=(pipe, output), daemon=True).start()
            for _ in range(2):
                try:
                    error = done.get(timeout=max(0, deadline - time.monotonic()))
                except Empty:
                    raise subprocess.TimeoutExpired(argv, timeout) from None
                if error is not None:
                    raise error
            proc.wait(timeout=deadline - time.monotonic())
        except BaseException:
            proc.kill()
            # A traceback can keep these buffers alive across several failed runs.
            with lock:
                stdout.clear()
                stderr.clear()
            raise  # Popen's context manager closes the pipes and reaps the child.

    return subprocess.CompletedProcess(argv, proc.returncode, _text(stdout), _text(stderr))
