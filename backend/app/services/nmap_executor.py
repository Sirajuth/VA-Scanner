"""Safe subprocess execution for scanner binaries.

Supports bounded output capture, hard timeouts and cooperative cancellation with
process-group termination so that no Nmap child process is orphaned.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

TERMINATION_GRACE_SECONDS = 5.0
POLL_INTERVAL_SECONDS = 0.5


@dataclass
class ProcessResult:
    exit_code: Optional[int] = None
    timed_out: bool = False
    cancelled: bool = False
    duration_seconds: float = 0.0
    stdout: bytes = b""
    stderr: bytes = b""
    truncated: bool = False
    error: Optional[str] = None


class _BoundedReader(threading.Thread):
    """Read a pipe to EOF while capping the number of retained bytes."""

    def __init__(self, stream, limit: int):
        super().__init__(daemon=True)
        self.stream = stream
        self.limit = max(0, int(limit))
        self.buffer = bytearray()
        self.total = 0

    @property
    def truncated(self) -> bool:
        return self.total > len(self.buffer)

    def run(self) -> None:  # pragma: no cover - exercised indirectly
        try:
            while True:
                chunk = self.stream.read(65536)
                if not chunk:
                    break
                self.total += len(chunk)
                remaining = self.limit - len(self.buffer)
                if remaining > 0:
                    self.buffer.extend(chunk[:remaining])
        except (OSError, ValueError):
            pass
        finally:
            try:
                self.stream.close()
            except (OSError, ValueError):
                pass


def terminate_process_group(proc: subprocess.Popen, grace: float = TERMINATION_GRACE_SECONDS) -> None:
    """Terminate the process and every child in its session/process group."""

    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, PermissionError):
        pgid = None

    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pgid = None

    if pgid is None:
        try:
            proc.terminate()
        except (ProcessLookupError, OSError):
            pass

    deadline = time.monotonic() + grace
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.1)

    if proc.poll() is None:
        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass

    try:
        proc.wait(timeout=grace)
    except (subprocess.TimeoutExpired, OSError):  # pragma: no cover
        pass


def run_process(
    argv: List[str],
    *,
    timeout_seconds: int,
    output_limit_bytes: int,
    cancel_check: Optional[Callable[[], bool]] = None,
    heartbeat: Optional[Callable[[float], None]] = None,
    cwd: Optional[str] = None,
    env: Optional[dict] = None,
) -> ProcessResult:
    """Execute ``argv`` without a shell, enforcing timeout and cancellation."""

    if not argv or not all(isinstance(arg, str) for arg in argv):
        raise ValueError("argv must be a non-empty list of strings")

    result = ProcessResult()
    started = time.monotonic()

    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            start_new_session=True,
            cwd=cwd,
            env=env,
        )
    except (OSError, ValueError) as exc:
        result.error = f"Failed to start process: {exc}"
        result.duration_seconds = time.monotonic() - started
        return result

    stdout_reader = _BoundedReader(proc.stdout, output_limit_bytes)
    stderr_reader = _BoundedReader(proc.stderr, output_limit_bytes)
    stdout_reader.start()
    stderr_reader.start()

    try:
        while True:
            if proc.poll() is not None:
                break
            elapsed = time.monotonic() - started
            if elapsed > timeout_seconds:
                result.timed_out = True
                terminate_process_group(proc)
                break
            if cancel_check is not None:
                try:
                    if cancel_check():
                        result.cancelled = True
                        terminate_process_group(proc)
                        break
                except Exception:  # pragma: no cover - defensive
                    pass
            if heartbeat is not None:
                try:
                    heartbeat(elapsed)
                except Exception:  # pragma: no cover - defensive
                    pass
            time.sleep(POLL_INTERVAL_SECONDS)
    finally:
        stdout_reader.join(timeout=TERMINATION_GRACE_SECONDS)
        stderr_reader.join(timeout=TERMINATION_GRACE_SECONDS)
        result.exit_code = proc.poll()

    result.stdout = bytes(stdout_reader.buffer)
    result.stderr = bytes(stderr_reader.buffer)
    result.truncated = stdout_reader.truncated or stderr_reader.truncated
    result.duration_seconds = time.monotonic() - started
    return result
