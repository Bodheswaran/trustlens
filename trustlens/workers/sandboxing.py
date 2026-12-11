"""Windows Job Object resource controls and restricted/low-integrity token launch.

Note: Windows Job Objects are resource and lifecycle controls, not a full OS
security sandbox. They cap memory, forbid UI interaction, and enforce
KILL_ON_JOB_CLOSE so no orphaned parser processes survive.
"""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

IS_WINDOWS = sys.platform == "win32"

# Windows constants
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

JobObjectBasicUIRestrictions = 4
JobObjectExtendedLimitInformation = 9

JOB_OBJECT_UILIMIT_HANDLES = 0x00000001
JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002
JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004
JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008
JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010
JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020
JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040
JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080

ALL_UI_RESTRICTIONS = (
    JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS
)

STARTF_USESTDHANDLES = 0x00000100
CREATE_NO_WINDOW = 0x08000000
CREATE_UNICODE_ENVIRONMENT = 0x00000400
STILL_ACTIVE = 259
TokenIntegrityLevel = 25
SE_GROUP_INTEGRITY = 0x00000020
LOW_INTEGRITY_SID = "S-1-16-4096"


if IS_WINDOWS:
    import msvcrt
    from ctypes import wintypes

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
        _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Sid", ctypes.c_void_p),
            ("Attributes", wintypes.DWORD),
        ]

    class TOKEN_MANDATORY_LABEL(ctypes.Structure):
        _fields_ = [("Label", SID_AND_ATTRIBUTES)]

    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    _kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL

    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE

    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    _kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateProcess.restype = wintypes.BOOL

    _kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD

    _kernel32.GetExitCodeProcess.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL

    _advapi32.CreateRestrictedToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.CreateRestrictedToken.restype = wintypes.BOOL

    _advapi32.ConvertStringSidToSidW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL

    _advapi32.SetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _advapi32.SetTokenInformation.restype = wintypes.BOOL

    _advapi32.CreateProcessAsUserW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW),
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    _advapi32.CreateProcessAsUserW.restype = wintypes.BOOL


@dataclass(frozen=True)
class IsolationStatus:
    """Truthful record of the actual OS isolation controls active on a worker."""

    platform: str
    job_object_active: bool
    memory_limit_bytes: int
    ui_restrictions_active: bool
    restricted_token_mode: str  # "restricted_low_integrity" | "fallback_standard" | "not_available"
    notes: str = ""


class Win32ProcessHandleAdapter:
    """subprocess.Popen-compatible wrapper for a Win32 CreateProcessAsUserW handle."""

    def __init__(
        self,
        *,
        pid: int,
        proc_handle: int,
        stdin: Any,
        stdout: Any,
        stderr: Any,
    ) -> None:
        self.pid = pid
        self._proc_handle = proc_handle
        self.stdin = stdin
        self.stdout = stdout
        self.stderr = stderr
        self.returncode: int | None = None

    def poll(self) -> int | None:
        if self.returncode is not None:
            return self.returncode
        code = wintypes.DWORD()
        ok = _kernel32.GetExitCodeProcess(
            wintypes.HANDLE(self._proc_handle), ctypes.byref(code)
        )
        if ok and code.value != STILL_ACTIVE:
            self.returncode = int(code.value)
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        ms = 0xFFFFFFFF if timeout is None else max(0, int(timeout * 1000))
        _kernel32.WaitForSingleObject(wintypes.HANDLE(self._proc_handle), ms)
        rc = self.poll()
        return 0 if rc is None else rc

    def kill(self) -> None:
        if self.poll() is None:
            _kernel32.TerminateProcess(wintypes.HANDLE(self._proc_handle), 1)

    def close_handle(self) -> None:
        if self._proc_handle:
            _kernel32.CloseHandle(wintypes.HANDLE(self._proc_handle))
            self._proc_handle = 0


class WindowsJobObject:
    """Manages a Windows Job Object handle with memory caps and KILL_ON_JOB_CLOSE."""

    def __init__(self, memory_limit_bytes: int = 512 * 1024 * 1024) -> None:
        self.memory_limit_bytes = memory_limit_bytes
        self.handle: int | None = None
        self.ui_restricted: bool = False

        if not IS_WINDOWS:
            return

        handle = _kernel32.CreateJobObjectW(None, None)
        if not handle:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
        self.handle = int(handle)

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        )
        # Allow 2 active processes so Windows venvlauncher.exe can hand off to python.exe
        # while still preventing fork-bomb process trees.
        info.BasicLimitInformation.ActiveProcessLimit = 2
        info.ProcessMemoryLimit = memory_limit_bytes
        info.JobMemoryLimit = memory_limit_bytes

        ok = _kernel32.SetInformationJobObject(
            wintypes.HANDLE(self.handle),
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            err = ctypes.get_last_error()
            self.close()
            raise OSError(err, "SetInformationJobObject (ExtendedLimit) failed")

        ui_info = JOBOBJECT_BASIC_UI_RESTRICTIONS(UIRestrictionsClass=ALL_UI_RESTRICTIONS)
        ui_ok = _kernel32.SetInformationJobObject(
            wintypes.HANDLE(self.handle),
            JobObjectBasicUIRestrictions,
            ctypes.byref(ui_info),
            ctypes.sizeof(ui_info),
        )
        self.ui_restricted = bool(ui_ok)

    def assign_pid(self, pid: int) -> bool:
        """Assign an existing subprocess PID to this Job Object."""
        if not IS_WINDOWS or self.handle is None:
            return False
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001
        proc_handle = _kernel32.OpenProcess(
            PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid
        )
        if not proc_handle:
            logger.warning("OpenProcess failed for pid=%s (err=%s)", pid, ctypes.get_last_error())
            return False
        try:
            ok = _kernel32.AssignProcessToJobObject(
                wintypes.HANDLE(self.handle), proc_handle
            )
            if not ok:
                logger.warning(
                    "AssignProcessToJobObject failed for pid=%s (err=%s)",
                    pid,
                    ctypes.get_last_error(),
                )
                return False
            return True
        finally:
            _kernel32.CloseHandle(proc_handle)

    def close(self) -> None:
        """Close Job Object handle (triggers KILL_ON_JOB_CLOSE on Windows)."""
        if IS_WINDOWS and self.handle is not None:
            _kernel32.CloseHandle(wintypes.HANDLE(self.handle))
            self.handle = None


def _try_spawn_restricted_low_integrity(
    command: list[str],
    *,
    env: dict[str, str],
) -> tuple[Win32ProcessHandleAdapter | None, str, str]:
    """Attempt real Win32 restricted + low-integrity token process creation.

    Returns (process_or_none, mode, reason).
    ONLY returns mode='restricted_low_integrity' if CreateProcessAsUserW succeeds.
    """
    if not IS_WINDOWS:
        return (None, "not_available", "Non-Windows platform: Windows token APIs not available")

    TOKEN_QUERY = 0x0008
    TOKEN_DUPLICATE = 0x0002
    TOKEN_ASSIGN_PRIMARY = 0x0001
    TOKEN_ADJUST_DEFAULT = 0x0080
    DISABLE_MAX_PRIVILEGE = 0x1

    cur_token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(
        _kernel32.GetCurrentProcess(),
        TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
        ctypes.byref(cur_token),
    ):
        err = ctypes.get_last_error()
        return (None, "fallback_standard", f"OpenProcessToken failed (winerr={err})")

    restricted_token = wintypes.HANDLE()
    low_sid = ctypes.c_void_p()
    pipe_fds: list[int] = []
    try:
        if not _advapi32.CreateRestrictedToken(
            cur_token,
            DISABLE_MAX_PRIVILEGE,
            0,
            None,
            0,
            None,
            0,
            None,
            ctypes.byref(restricted_token),
        ):
            err = ctypes.get_last_error()
            return (None, "fallback_standard", f"CreateRestrictedToken failed (winerr={err})")

        if not _advapi32.ConvertStringSidToSidW(LOW_INTEGRITY_SID, ctypes.byref(low_sid)):
            err = ctypes.get_last_error()
            return (None, "fallback_standard", f"ConvertStringSidToSidW failed (winerr={err})")

        tml = TOKEN_MANDATORY_LABEL(
            Label=SID_AND_ATTRIBUTES(Sid=low_sid, Attributes=SE_GROUP_INTEGRITY)
        )
        if not _advapi32.SetTokenInformation(
            restricted_token,
            TokenIntegrityLevel,
            ctypes.byref(tml),
            ctypes.sizeof(tml),
        ):
            err = ctypes.get_last_error()
            return (
                None,
                "fallback_standard",
                f"SetTokenInformation(TokenIntegrityLevel=Low) failed (winerr={err})",
            )

        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        pipe_fds = [in_r, in_w, out_r, out_w, err_r, err_w]
        for child_fd in (in_r, out_w, err_w):
            os.set_inheritable(child_fd, True)
        for parent_fd in (in_w, out_r, err_r):
            os.set_inheritable(parent_fd, False)

        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(STARTUPINFOW)
        si.dwFlags = STARTF_USESTDHANDLES
        si.hStdInput = msvcrt.get_osfhandle(in_r)
        si.hStdOutput = msvcrt.get_osfhandle(out_w)
        si.hStdError = msvcrt.get_osfhandle(err_w)

        pi = PROCESS_INFORMATION()
        cmdline = subprocess.list2cmdline(command)
        env_block_str = "\x00".join(f"{k}={v}" for k, v in env.items()) + "\x00\x00"
        env_buf = ctypes.create_unicode_buffer(env_block_str)
        ok = _advapi32.CreateProcessAsUserW(
            restricted_token,
            None,
            cmdline,
            None,
            None,
            True,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            ctypes.byref(env_buf),
            os.getcwd(),
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        if not ok:
            err = ctypes.get_last_error()
            return (
                None,
                "fallback_standard",
                f"CreateProcessAsUserW with low-integrity restricted token unavailable (winerr={err}); using standard Popen + Job Object",
            )

        _kernel32.CloseHandle(pi.hThread)
        # Close child-end descriptors in parent; wrap parent ends as binary streams
        for child_fd in (in_r, out_w, err_w):
            os.close(child_fd)
        pipe_fds = []
        proc_adapter = Win32ProcessHandleAdapter(
            pid=int(pi.dwProcessId),
            proc_handle=int(pi.hProcess),
            stdin=os.fdopen(in_w, "wb", buffering=0),
            stdout=os.fdopen(out_r, "rb"),
            stderr=os.fdopen(err_r, "rb"),
        )
        return (
            proc_adapter,
            "restricted_low_integrity",
            "Worker launched via CreateProcessAsUserW with restricted low-integrity token",
        )
    except Exception as exc:  # pragma: no cover - defensive fallback
        return (None, "fallback_standard", f"Restricted token launch failed: {exc}")
    finally:
        for fd in pipe_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        if low_sid.value:
            _kernel32.LocalFree(low_sid.value)
        if restricted_token.value:
            _kernel32.CloseHandle(restricted_token)
        if cur_token.value:
            _kernel32.CloseHandle(cur_token)


def launch_isolated_worker(
    command: list[str],
    *,
    env: dict[str, str],
    memory_limit_bytes: int,
    prefer_restricted_token: bool = True,
) -> tuple[Any, WindowsJobObject | None, IsolationStatus]:
    """Launch a worker process, attempting restricted low-integrity token + Job Object.

    Truthfully reports the exact isolation mode actually active on the spawned process.
    """
    proc: Any = None
    token_mode = "not_available" if not IS_WINDOWS else "fallback_standard"
    token_note = "Non-Windows platform: Windows token APIs not available"

    if IS_WINDOWS and prefer_restricted_token:
        proc, token_mode, token_note = _try_spawn_restricted_low_integrity(
            command, env=env
        )
    elif IS_WINDOWS:
        token_mode = "fallback_standard"
        token_note = "Restricted token disabled by caller; using standard Popen + Job Object"

    if proc is None:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            creationflags=creationflags,
        )

    job: WindowsJobObject | None = None
    assigned = False
    if IS_WINDOWS:
        try:
            job = WindowsJobObject(memory_limit_bytes=memory_limit_bytes)
            assigned = job.assign_pid(proc.pid)
        except Exception as exc:
            logger.warning("Failed to attach Windows Job Object to worker %s: %s", proc.pid, exc)
            if job is not None:
                job.close()
                job = None

    isolation = build_isolation_status(
        job=job,
        assigned=assigned,
        memory_limit_bytes=memory_limit_bytes,
        token_mode=token_mode,
        token_note=token_note,
    )
    return proc, job, isolation


def build_isolation_status(
    *,
    job: WindowsJobObject | None,
    assigned: bool,
    memory_limit_bytes: int,
    token_mode: str,
    token_note: str,
) -> IsolationStatus:
    """Summarize actual active isolation controls for diagnostics and audit logs."""
    if not IS_WINDOWS:
        return IsolationStatus(
            platform=sys.platform,
            job_object_active=False,
            memory_limit_bytes=memory_limit_bytes,
            ui_restrictions_active=False,
            restricted_token_mode="not_available",
            notes=token_note,
        )
    return IsolationStatus(
        platform="win32",
        job_object_active=bool(job is not None and assigned),
        memory_limit_bytes=memory_limit_bytes,
        ui_restrictions_active=bool(job is not None and job.ui_restricted and assigned),
        restricted_token_mode=token_mode,
        notes=token_note,
    )
