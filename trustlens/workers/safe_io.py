"""Single-handle race-hardened read-only file opener and reader for worker parsers.

Eliminates path-check-then-read TOCTOU races by opening a single handle with
reparse-point / symlink rejection on the handle itself, then hashing and
reading bytes from that exact handle while detecting mid-read size changes.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

IS_WINDOWS = sys.platform == "win32"
CHUNK_SIZE = 1024 * 1024  # 1 MB

if IS_WINDOWS:
    import msvcrt
    from ctypes import wintypes

    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    FILE_SHARE_DELETE = 0x00000004
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_DIRECTORY = 0x00000010
    FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
    FILE_TYPE_DISK = 0x0001
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", FILETIME),
            ("ftLastAccessTime", FILETIME),
            ("ftLastWriteTime", FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE

    _kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(BY_HANDLE_FILE_INFORMATION),
    ]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL

    _kernel32.GetFileType.argtypes = [wintypes.HANDLE]
    _kernel32.GetFileType.restype = wintypes.DWORD

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL


@dataclass(frozen=True)
class SafeReadResult:
    """Result of reading and hashing a single opened file handle."""

    ok: bool
    error: str | None = None
    cannot_inspect: bool = False
    cannot_inspect_reason: str | None = None
    data: bytes | None = None
    header: bytes = b""
    entropy_sample: bytes = b""
    size_bytes: int = 0
    initial_size_bytes: int = 0
    sha256: str | None = None
    md5: str | None = None
    file_changed_during_read: bool = False


def _open_single_handle_readonly(file_path: Path) -> tuple[BinaryIO, os.stat_result]:
    """Open a regular non-symlink/non-reparse file safely in read-only binary mode."""
    if IS_WINDOWS:
        handle = _kernel32.CreateFileW(
            str(file_path),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
            None,
        )
        if not handle or handle == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise OSError(err, f"Cannot open file read-only (winerr={err})")

        try:
            if _kernel32.GetFileType(handle) != FILE_TYPE_DISK:
                raise PermissionError("Non-disk file handle rejected by worker policy")
            info = BY_HANDLE_FILE_INFORMATION()
            if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
                err = ctypes.get_last_error()
                raise OSError(err, f"GetFileInformationByHandle failed (winerr={err})")
            attrs = int(info.dwFileAttributes)
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                raise PermissionError("Symlink or NTFS reparse point rejected by worker policy")
            if attrs & FILE_ATTRIBUTE_DIRECTORY:
                raise IsADirectoryError("Target path is a directory, not a regular file")
            fd = msvcrt.open_osfhandle(int(handle), os.O_RDONLY)
            initial_stat = os.fstat(fd)
        except Exception:
            _kernel32.CloseHandle(handle)
            raise

        return os.fdopen(fd, "rb"), initial_stat

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(file_path), flags)
    try:
        st = os.fstat(fd)
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError("Symlink rejected by worker policy")
        if not stat.S_ISREG(st.st_mode):
            raise IsADirectoryError("Target path is not a regular file")
        initial_stat = st
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb"), initial_stat


def safe_read_readonly(
    file_path: Path,
    *,
    max_deep_parse_bytes: int,
    max_hash_bytes: int,
    buffer_bytes: bool = True,
    max_entropy_sample_bytes: int = 2 * 1024 * 1024,
) -> SafeReadResult:
    """Open target once, reject symlinks/reparse points, and read/hash same bytes."""
    try:
        fh, initial_stat = _open_single_handle_readonly(file_path)
    except PermissionError as exc:
        return SafeReadResult(ok=False, error=str(exc))
    except OSError as exc:
        return SafeReadResult(
            ok=False,
            error=f"Target path could not be opened safely: {exc}",
        )

    with fh:
        initial_size = int(initial_stat.st_size)
        if initial_size > max_hash_bytes:
            return SafeReadResult(
                ok=True,
                cannot_inspect=True,
                cannot_inspect_reason=(
                    f"File exceeds {max_hash_bytes // (1024 * 1024)} MB max hashing bound "
                    f"({initial_size} bytes)"
                ),
                size_bytes=initial_size,
                initial_size_bytes=initial_size,
            )

        sha256_h = hashlib.sha256()
        md5_h = hashlib.md5()
        header = b""
        entropy_sample = bytearray()
        buffered = bytearray() if (buffer_bytes and initial_size <= max_deep_parse_bytes) else None
        total_read = 0
        exceeded_deep = initial_size > max_deep_parse_bytes
        exceeded_hash = False

        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            if not header:
                header = chunk[:64]
            total_read += len(chunk)
            if total_read > max_hash_bytes:
                exceeded_hash = True
                break
            sha256_h.update(chunk)
            md5_h.update(chunk)
            if len(entropy_sample) < max_entropy_sample_bytes:
                needed = max_entropy_sample_bytes - len(entropy_sample)
                entropy_sample.extend(chunk[:needed])
            if buffered is not None:
                if len(buffered) + len(chunk) <= max_deep_parse_bytes:
                    buffered.extend(chunk)
                else:
                    # File grew past deep-parse cap mid-read!
                    buffered = None
                    exceeded_deep = True

        try:
            end_stat = os.fstat(fh.fileno())
        except OSError:
            end_stat = None
        changed = (
            total_read != initial_size
            or end_stat is None
            or int(end_stat.st_size) != initial_size
            or int(end_stat.st_mtime_ns) != int(initial_stat.st_mtime_ns)
            or int(end_stat.st_ctime_ns) != int(initial_stat.st_ctime_ns)
        )

        if exceeded_hash:
            return SafeReadResult(
                ok=True,
                cannot_inspect=True,
                cannot_inspect_reason="File grew beyond max hashing bound during inspection",
                header=header,
                size_bytes=total_read,
                initial_size_bytes=initial_size,
                file_changed_during_read=True,
            )

        reason: str | None = None
        cannot_inspect = exceeded_deep or changed
        if exceeded_deep:
            reason = (
                f"File exceeds {max_deep_parse_bytes // (1024 * 1024)} MB deep-parse limit "
                f"({total_read} bytes)"
            )
            if changed:
                reason += " (file size changed during inspection)"
        elif changed:
            reason = "File changed during inspection; stable artifact contents could not be confirmed"

        return SafeReadResult(
            ok=True,
            cannot_inspect=cannot_inspect,
            cannot_inspect_reason=reason,
            data=bytes(buffered) if buffered is not None and not changed else None,
            header=header,
            entropy_sample=bytes(entropy_sample),
            size_bytes=total_read,
            initial_size_bytes=initial_size,
            sha256=sha256_h.hexdigest(),
            md5=md5_h.hexdigest(),
            file_changed_during_read=changed,
        )
