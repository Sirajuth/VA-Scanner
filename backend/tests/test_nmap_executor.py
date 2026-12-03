"""Tests for the safe subprocess executor (timeout, cancellation, output caps)."""

import sys
import time

from app.services.nmap_executor import run_process


def test_runs_process_and_captures_output():
    result = run_process(
        [sys.executable, "-c", "print('hello-nmap'); print('err', file=__import__('sys').stderr)"],
        timeout_seconds=30,
        output_limit_bytes=1024,
    )
    assert result.exit_code == 0
    assert b"hello-nmap" in result.stdout
    assert b"err" in result.stderr
    assert not result.timed_out
    assert not result.cancelled
    assert result.duration_seconds >= 0


def test_non_zero_exit_code_is_reported():
    result = run_process(
        [sys.executable, "-c", "raise SystemExit(3)"],
        timeout_seconds=30,
        output_limit_bytes=1024,
    )
    assert result.exit_code == 3


def test_timeout_terminates_process():
    started = time.monotonic()
    result = run_process(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout_seconds=1,
        output_limit_bytes=1024,
    )
    assert result.timed_out is True
    assert result.exit_code is not None
    assert time.monotonic() - started < 15


def test_cancellation_terminates_process():
    started = time.monotonic()
    calls = {"count": 0}

    def cancel_check() -> bool:
        calls["count"] += 1
        return calls["count"] >= 2

    result = run_process(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout_seconds=60,
        output_limit_bytes=1024,
        cancel_check=cancel_check,
    )
    assert result.cancelled is True
    assert time.monotonic() - started < 15


def test_output_is_bounded():
    result = run_process(
        [sys.executable, "-c", "print('x' * 200000)"],
        timeout_seconds=30,
        output_limit_bytes=1000,
    )
    assert result.truncated is True
    assert len(result.stdout) <= 1000


def test_invalid_argv_is_rejected_safely():
    try:
        run_process([], timeout_seconds=5, output_limit_bytes=10)
    except ValueError:
        return
    raise AssertionError("empty argv must raise ValueError")


def test_missing_binary_returns_error_instead_of_raising():
    result = run_process(
        ["/nonexistent/nmap-binary", "--version"],
        timeout_seconds=5,
        output_limit_bytes=1024,
    )
    assert result.error is not None
    assert result.exit_code is None
