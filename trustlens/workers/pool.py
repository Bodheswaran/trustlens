"""Warm pool of 2-4 isolated parser worker subprocesses with bounded stderr draining."""

from __future__ import annotations

import collections
import json
import logging
import os
import queue
import sys
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from trustlens.workers.sandboxing import (
    IsolationStatus,
    WindowsJobObject,
    launch_isolated_worker,
)

logger = logging.getLogger(__name__)

DEFAULT_POOL_SIZE = 2
MIN_POOL_SIZE = 1
MAX_POOL_SIZE = 4
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MEMORY_LIMIT_BYTES = 512 * 1024 * 1024  # 512 MB
DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MB
MAX_STDERR_LINES = 64
MAX_STDERR_LINE_BYTES = 256
MAX_STDERR_BUFFER_BYTES = 16 * 1024


class WorkerError(RuntimeError):
    """Raised when a worker task fails, times out, or exceeds pipe limits."""


class WorkerTimeoutError(WorkerError):
    """Raised when a worker exceeds the hard execution timeout."""


def _sanitize_stderr_line(raw: bytes) -> str:
    """Decode and cap a diagnostic stderr line without retaining huge payloads."""
    text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
    if len(text) > MAX_STDERR_LINE_BYTES:
        text = text[:MAX_STDERR_LINE_BYTES] + "...[truncated]"
    return text


@dataclass
class _WorkerSlot:
    slot_id: int
    process: Any
    job: WindowsJobObject | None
    isolation: IsolationStatus
    stderr_lines: collections.deque[str] = field(
        default_factory=lambda: collections.deque(maxlen=MAX_STDERR_LINES)
    )
    stderr_bytes: int = 0
    stderr_dropped: int = 0
    stderr_lock: threading.Lock = field(default_factory=threading.Lock)
    stderr_thread: threading.Thread | None = None
    tasks_completed: int = 0

    @property
    def pid(self) -> int:
        return int(self.process.pid)

    def is_alive(self) -> bool:
        return self.process.poll() is None

    def append_stderr(self, line: str) -> None:
        if not line:
            return
        with self.stderr_lock:
            line_bytes = len(line.encode("utf-8", errors="replace"))
            while self.stderr_lines and self.stderr_bytes + line_bytes > MAX_STDERR_BUFFER_BYTES:
                removed = self.stderr_lines.popleft()
                self.stderr_bytes = max(
                    0, self.stderr_bytes - len(removed.encode("utf-8", errors="replace"))
                )
                self.stderr_dropped += 1
            if len(self.stderr_lines) == self.stderr_lines.maxlen:
                removed = self.stderr_lines.popleft()
                self.stderr_bytes = max(
                    0, self.stderr_bytes - len(removed.encode("utf-8", errors="replace"))
                )
                self.stderr_dropped += 1
            self.stderr_lines.append(line)
            self.stderr_bytes += line_bytes

    def recent_stderr(self) -> list[str]:
        with self.stderr_lock:
            return list(self.stderr_lines)


class WorkerPool:
    """Persistent warm pool of isolated parser workers with respawn-on-fault."""

    def __init__(
        self,
        *,
        pool_size: int = DEFAULT_POOL_SIZE,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        memory_limit_bytes: int = DEFAULT_MEMORY_LIMIT_BYTES,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        worker_command: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        prefer_restricted_token: bool = True,
    ) -> None:
        if not (MIN_POOL_SIZE <= pool_size <= MAX_POOL_SIZE):
            raise ValueError(
                f"pool_size must be between {MIN_POOL_SIZE} and {MAX_POOL_SIZE}"
            )
        self.pool_size = pool_size
        self.timeout_seconds = timeout_seconds
        self.memory_limit_bytes = memory_limit_bytes
        self.max_response_bytes = max_response_bytes
        self.worker_command = worker_command or [
            sys.executable,
            "-m",
            "trustlens.workers.parser_worker",
        ]
        self.extra_env = extra_env or {}
        self.prefer_restricted_token = prefer_restricted_token

        self._available: queue.Queue[_WorkerSlot] = queue.Queue()
        self._slots: list[_WorkerSlot] = []
        self._lifecycle_lock = threading.Lock()
        self._closed = False
        self.respawn_count = 0

        self._start_all()

    def _start_stderr_drain(self, slot: _WorkerSlot) -> None:
        stderr_pipe = slot.process.stderr
        if stderr_pipe is None:
            return

        def _drain() -> None:
            try:
                while True:
                    chunk = stderr_pipe.readline(4096)
                    if not chunk:
                        break
                    slot.append_stderr(_sanitize_stderr_line(chunk))
            except Exception:
                pass

        t = threading.Thread(
            target=_drain,
            name=f"worker-stderr-{slot.slot_id}-{slot.pid}",
            daemon=True,
        )
        slot.stderr_thread = t
        t.start()

    def _spawn_slot(self, slot_id: int) -> _WorkerSlot:
        env = os.environ.copy()
        env.update(self.extra_env)

        proc, job, isolation = launch_isolated_worker(
            self.worker_command,
            env=env,
            memory_limit_bytes=self.memory_limit_bytes,
            prefer_restricted_token=self.prefer_restricted_token,
        )
        slot = _WorkerSlot(
            slot_id=slot_id,
            process=proc,
            job=job,
            isolation=isolation,
        )
        self._start_stderr_drain(slot)
        return slot

    def _start_all(self) -> None:
        with self._lifecycle_lock:
            for slot_id in range(self.pool_size):
                slot = self._spawn_slot(slot_id)
                self._slots.append(slot)
                self._available.put(slot)

    def _terminate_slot(self, slot: _WorkerSlot) -> None:
        try:
            if slot.process.poll() is None:
                slot.process.kill()
                slot.process.wait(timeout=3.0)
        except Exception:
            pass
        finally:
            for pipe in (slot.process.stdin, slot.process.stdout, slot.process.stderr):
                try:
                    if pipe is not None:
                        pipe.close()
                except Exception:
                    pass
            if slot.stderr_thread is not None and slot.stderr_thread.is_alive():
                slot.stderr_thread.join(timeout=0.5)
            if hasattr(slot.process, "close_handle"):
                try:
                    slot.process.close_handle()
                except Exception:
                    pass
            if slot.job is not None:
                slot.job.close()

    def _respawn_slot(self, failed_slot: _WorkerSlot) -> _WorkerSlot:
        self._terminate_slot(failed_slot)
        new_slot = self._spawn_slot(failed_slot.slot_id)
        with self._lifecycle_lock:
            for idx, existing in enumerate(self._slots):
                if existing is failed_slot:
                    self._slots[idx] = new_slot
                    break
            self.respawn_count += 1
        return new_slot

    def _read_bounded_line(
        self, stdout_pipe: Any, timeout_seconds: float
    ) -> bytes:
        """Read a single newline-delimited JSON line with hard timeout and byte cap."""
        result_q: queue.Queue[bytes | BaseException] = queue.Queue(maxsize=1)

        def _reader() -> None:
            try:
                buf = bytearray()
                while True:
                    chunk = stdout_pipe.readline(65536)
                    if not chunk:
                        result_q.put(bytes(buf))
                        return
                    buf.extend(chunk)
                    if len(buf) > self.max_response_bytes:
                        result_q.put(
                            WorkerError(
                                f"Worker response exceeded {self.max_response_bytes} bytes"
                            )
                        )
                        return
                    if buf.endswith(b"\n"):
                        result_q.put(bytes(buf))
                        return
            except BaseException as exc:  # pragma: no cover - defensive
                result_q.put(exc)

        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        try:
            item = result_q.get(timeout=timeout_seconds)
        except queue.Empty as exc:
            raise WorkerTimeoutError(
                f"Worker timed out after {timeout_seconds:.2f}s"
            ) from exc

        if isinstance(item, BaseException):
            if isinstance(item, WorkerError):
                raise item
            raise WorkerError(str(item)) from item
        if not item:
            raise WorkerError("Worker exited or closed stdout unexpectedly")
        return item

    def execute(
        self,
        action: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Run one action on an available warm worker; respawn immediately on fault."""
        if self._closed:
            raise WorkerError("WorkerPool is closed")

        effective_timeout = (
            self.timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        slot = self._available.get(timeout=effective_timeout + 5.0)
        healthy = False
        try:
            if not slot.is_alive():
                slot = self._respawn_slot(slot)

            req_id = str(uuid.uuid4())
            request = {"id": req_id, "action": action, **(payload or {})}
            encoded = (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8")

            assert slot.process.stdin is not None
            assert slot.process.stdout is not None

            slot.process.stdin.write(encoded)
            slot.process.stdin.flush()

            raw_line = self._read_bounded_line(slot.process.stdout, effective_timeout)
            resp = json.loads(raw_line.decode("utf-8"))
            if not isinstance(resp, dict):
                raise WorkerError("Worker response was not a JSON object")
            if resp.get("id") != req_id:
                raise WorkerError("Worker response ID mismatch")

            slot.tasks_completed += 1
            healthy = True
            return resp
        except WorkerError as exc:
            recent = slot.recent_stderr()
            if recent:
                logger.warning("Worker %s error (%s); recent stderr tail: %s", slot.pid, exc, recent[-3:])
            if not self._closed:
                replacement = self._respawn_slot(slot)
                self._available.put(replacement)
            raise
        except Exception:
            if not self._closed:
                replacement = self._respawn_slot(slot)
                self._available.put(replacement)
            raise
        finally:
            if healthy:
                if self._closed:
                    self._terminate_slot(slot)
                else:
                    self._available.put(slot)

    def execute_stream(
        self,
        action: str,
        payload: dict[str, Any] | None,
        on_event: Callable[[dict[str, Any]], None],
        *,
        timeout_seconds: float | None = None,
        max_total_bytes: int = 8 * 1024 * 1024,
    ) -> dict[str, Any]:
        """Consume bounded JSONL worker events while holding one worker slot."""
        if self._closed:
            raise WorkerError("WorkerPool is closed")
        effective_timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        slot = self._available.get(timeout=effective_timeout + 5.0)
        healthy = False
        try:
            if not slot.is_alive():
                slot = self._respawn_slot(slot)
            req_id = str(uuid.uuid4())
            request = {"id": req_id, "action": action, **(payload or {})}
            encoded = (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8")
            assert slot.process.stdin is not None
            assert slot.process.stdout is not None
            slot.process.stdin.write(encoded)
            slot.process.stdin.flush()

            deadline = time.monotonic() + effective_timeout
            total_bytes = 0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise WorkerTimeoutError(f"Worker stream timed out after {effective_timeout:.2f}s")
                raw_line = self._read_bounded_line(slot.process.stdout, remaining)
                total_bytes += len(raw_line)
                if total_bytes > max_total_bytes:
                    raise WorkerError(f"Worker stream exceeded {max_total_bytes} bytes")
                event = json.loads(raw_line.decode("utf-8"))
                if not isinstance(event, dict) or event.get("id") != req_id:
                    raise WorkerError("Worker stream event ID mismatch")
                if event.get("ok") is False or event.get("event") == "error":
                    raise WorkerError(str(event.get("error") or "Worker stream failed"))
                on_event(event)
                if event.get("event") == "complete":
                    slot.tasks_completed += 1
                    healthy = True
                    return event
        except WorkerError as exc:
            recent = slot.recent_stderr()
            if recent:
                logger.warning("Worker %s stream error (%s); recent stderr tail: %s", slot.pid, exc, recent[-3:])
            if not self._closed:
                replacement = self._respawn_slot(slot)
                self._available.put(replacement)
            raise
        except Exception:
            if not self._closed:
                replacement = self._respawn_slot(slot)
                self._available.put(replacement)
            raise
        finally:
            if healthy:
                if self._closed:
                    self._terminate_slot(slot)
                else:
                    self._available.put(slot)

    def active_pids(self) -> list[int]:
        with self._lifecycle_lock:
            return [s.pid for s in self._slots if s.is_alive()]

    def isolation_statuses(self) -> list[IsolationStatus]:
        with self._lifecycle_lock:
            return [s.isolation for s in self._slots]

    def worker_diagnostics(self) -> list[dict[str, Any]]:
        """Return non-sensitive worker isolation and stderr buffer metrics."""
        with self._lifecycle_lock:
            out: list[dict[str, Any]] = []
            for s in self._slots:
                with s.stderr_lock:
                    dropped = s.stderr_dropped
                    buffered = len(s.stderr_lines)
                out.append(
                    {
                        "slot_id": s.slot_id,
                        "pid": s.pid,
                        "alive": s.is_alive(),
                        "tasks_completed": s.tasks_completed,
                        "stderr_buffered_lines": buffered,
                        "stderr_dropped_lines": dropped,
                        "isolation": {
                            "platform": s.isolation.platform,
                            "job_object_active": s.isolation.job_object_active,
                            "ui_restrictions_active": s.isolation.ui_restrictions_active,
                            "memory_limit_bytes": s.isolation.memory_limit_bytes,
                            "restricted_token_mode": s.isolation.restricted_token_mode,
                            "notes": s.isolation.notes,
                        },
                    }
                )
            return out

    def shutdown(self) -> None:
        if self._closed:
            return
        self._closed = True
        with self._lifecycle_lock:
            for slot in self._slots:
                self._terminate_slot(slot)
            self._slots.clear()

    def __enter__(self) -> WorkerPool:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.shutdown()
