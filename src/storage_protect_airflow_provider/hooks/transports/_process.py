# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Child process with a deadline measured from its start."""

from __future__ import annotations

import logging
import os
import selectors
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from types import TracebackType

from storage_protect_airflow_provider.exceptions import (
    StorageProtectCommandError,
    StorageProtectConfigError,
    StorageProtectProtocolError,
    StorageProtectTimeoutError,
)

log = logging.getLogger(__name__)

MAX_STDERR_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_LINE_BYTES = 16 * 1024 * 1024
_CLEANUP_TIMEOUT_SECONDS = 5.0
# After the kill, a descendant that left the process group may still hold a pipe open.
_PIPE_GRACE_SECONDS = 1.0


class ClientProcess:
    """Run a command and read its output without deadlocks.

    A separate timer kills the process group at the deadline, even if the client never
    prints a line, and a separate thread drains ``stderr``. Leaving the ``with`` block
    always ends the process.
    """

    def __init__(
        self,
        args: Sequence[str],
        env: Mapping[str, str],
        timeout_seconds: float | None,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    ) -> None:
        self._args = list(args)
        self._env = dict(env)
        self._timeout_seconds = timeout_seconds
        self._max_line_bytes = max_line_bytes
        self._lock = threading.Lock()
        self._finished = False
        self._timed_out = False
        self._stderr = bytearray()
        self._stderr_incomplete = False
        self._deadline: float | None = None
        self._timer: threading.Timer | None = None
        self._stderr_thread: threading.Thread | None = None

    def __enter__(self) -> ClientProcess:
        if self._timeout_seconds is not None:
            self._deadline = time.monotonic() + self._timeout_seconds
        try:
            self._process = subprocess.Popen(  # noqa: S603
                self._args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                env=self._env,
                # Own process group: a wrapper script's children must be killed too.
                start_new_session=True,
            )
        except (OSError, ValueError) as exc:
            raise StorageProtectConfigError(
                f"Cannot start {self._args[0]!r}: {type(exc).__name__}. Check dsmadmc_path."
            ) from exc
        try:
            if self._deadline is not None:
                remaining = max(0.0, self._deadline - time.monotonic())
                self._timer = threading.Timer(remaining, self._on_deadline)
                self._timer.daemon = True
                self._timer.start()
            self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
            self._stderr_thread.start()
        except BaseException:
            self._close()
            raise
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._close()

    def _drain_stderr(self) -> None:
        stream = self._process.stderr
        if stream is None:
            return
        try:
            while chunk := stream.read1(65536):  # type: ignore[attr-defined]
                if len(self._stderr) + len(chunk) <= MAX_STDERR_BYTES:
                    self._stderr += chunk
                else:
                    self._stderr_incomplete = True
        except (OSError, ValueError):
            self._stderr_incomplete = True

    def _kill(self) -> None:
        """Kill the whole group.

        The caller holds the lock. The process has not been reaped yet, so its ID cannot
        belong to another process.
        """
        if sys.platform == "win32":
            self._process.kill()
            return
        try:
            os.killpg(self._process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            self._process.kill()

    def _on_deadline(self) -> None:
        with self._lock:
            if not self._finished:
                self._timed_out = True
                self._kill()

    def _close(self) -> None:
        with self._lock:
            if not self._finished:
                self._kill()
                self._finished = True
        if self._timer is not None:
            self._timer.cancel()
        try:
            self._process.wait(timeout=_CLEANUP_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            log.warning("Process %d did not exit after SIGKILL.", self._process.pid)
        stderr_is_read = False
        if self._stderr_thread is not None and self._stderr_thread.ident is not None:
            self._stderr_thread.join(timeout=_CLEANUP_TIMEOUT_SECONDS)
            stderr_is_read = self._stderr_thread.is_alive()
        if self._process.stdout is not None:
            self._process.stdout.close()
        if self._process.stderr is not None and not stderr_is_read:
            self._process.stderr.close()

    def _seconds_left(self) -> float | None:
        """Time until the pipes are given up, slightly after the deadline."""
        if self._deadline is None:
            return None
        return max(0.0, self._deadline + _PIPE_GRACE_SECONDS - time.monotonic())

    def _read_stdout(self) -> Iterator[tuple[bytes, bool]]:
        """Yield raw lines with whether a line feed terminated each one."""
        if self._process.stdout is None:
            return
        descriptor = self._process.stdout.fileno()
        pending = b""
        with selectors.DefaultSelector() as selector:
            selector.register(descriptor, selectors.EVENT_READ)
            while selector.select(timeout=self._seconds_left()):
                chunk = os.read(descriptor, 65536)
                if not chunk:
                    break
                *complete, pending = (pending + chunk).split(b"\n")
                if max(map(len, (*complete, pending))) > self._max_line_bytes:
                    raise StorageProtectProtocolError(
                        f"dsmadmc printed a line longer than {self._max_line_bytes} bytes. Select "
                        "fewer columns; for large queries use StorageProtectExportOperator."
                    )
                for line in complete:
                    yield line, True
        if pending:
            yield pending, False

    def lines(self, max_bytes: int | None = None) -> Iterator[str]:
        """Yield ``stdout`` lines, at most ``max_bytes`` in total; only a line feed ends a line."""
        warned = False
        total = 0
        for raw_line, had_newline in self._read_stdout():
            total += len(raw_line) + (1 if had_newline else 0)
            if max_bytes is not None and total > max_bytes:
                raise StorageProtectProtocolError(
                    f"The dsmadmc output is larger than {max_bytes} bytes. Use "
                    "StorageProtectExportOperator for large queries."
                )
            try:
                yield raw_line.decode("utf-8")
            except UnicodeDecodeError:
                if not warned:
                    log.warning("The client output is not valid UTF-8; characters were replaced.")
                    warned = True
                yield raw_line.decode("utf-8", errors="replace")

    def finish(self) -> tuple[int, str]:
        """Wait for the exit after ``lines()`` ended; return the exit code and ``stderr``."""
        if self._stderr_thread is not None:
            self._stderr_thread.join(self._seconds_left())
            if self._stderr_thread.is_alive():
                self._timed_out = True
        if sys.platform != "win32":
            # Wait without reaping: the process ID stays reserved until the group is killed.
            os.waitid(os.P_PID, self._process.pid, os.WEXITED | os.WNOWAIT)
        with self._lock:
            if self._deadline is not None and time.monotonic() > self._deadline:
                self._timed_out = True
            if sys.platform != "win32":
                self._kill()  # children left behind by a wrapper script
            return_code = self._process.wait()
            self._finished = True
        if self._timed_out:
            raise StorageProtectTimeoutError(
                f"dsmadmc exceeded {self._timeout_seconds:g} s and was stopped. The server "
                "may still be running the query."
            )
        if self._stderr_incomplete:
            raise StorageProtectCommandError(
                "The stderr output of dsmadmc could not be read completely.",
                return_code=return_code,
            )
        return return_code, self._stderr.decode("utf-8", errors="replace")
