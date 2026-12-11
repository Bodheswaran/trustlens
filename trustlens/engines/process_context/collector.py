"""Read-only process, service, and socket correlation collector (PID + start_time)."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import psutil


@dataclass
class ProcessRecord:
    """Process identity anchored by (pid, start_time, exe_path) to handle PID reuse."""

    pid: int
    ppid: int
    name: str
    exe_path: str | None
    start_time: datetime
    cmdline: list[str] = field(default_factory=list)
    username: str | None = None
    sockets: list[dict[str, Any]] = field(default_factory=list)

    @property
    def identity_key(self) -> str:
        return f"{self.pid}:{self.start_time.isoformat()}"


def collect_processes_and_sockets() -> tuple[list[ProcessRecord], list[dict[str, Any]], list[str]]:
    """Enumerate running processes, services, and sockets read-only."""
    errors: list[str] = []
    procs: list[ProcessRecord] = []

    sockets_by_pid: dict[int, list[dict[str, Any]]] = {}
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.pid is None:
                continue
            sockets_by_pid.setdefault(c.pid, []).append(
                {
                    "status": str(c.status),
                    "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                    "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                }
            )
    except (psutil.AccessDenied, OSError, RuntimeError) as exc:
        errors.append(f"Socket mapping restricted: {exc}")

    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "create_time", "cmdline", "username"]):
        try:
            info = p.info
            ctime = float(info.get("create_time") or 0.0)
            start_dt = datetime.fromtimestamp(ctime, tz=timezone.utc)
            pid = int(info["pid"])
            procs.append(
                ProcessRecord(
                    pid=pid,
                    ppid=int(info.get("ppid") or 0),
                    name=str(info.get("name") or f"pid_{pid}"),
                    exe_path=info.get("exe"),
                    start_time=start_dt,
                    cmdline=list(info.get("cmdline") or [])[:16],
                    username=info.get("username"),
                    sockets=sockets_by_pid.get(pid, []),
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue

    services: list[dict[str, Any]] = []
    if sys.platform == "win32":
        try:
            for svc in psutil.win_service_iter():
                try:
                    d = svc.as_dict()
                    services.append(
                        {
                            "name": d.get("name"),
                            "display_name": d.get("display_name"),
                            "status": d.get("status"),
                            "pid": d.get("pid"),
                            "binpath": d.get("binpath"),
                        }
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    continue
        except (psutil.AccessDenied, OSError, RuntimeError) as exc:
            errors.append(f"Service enumeration restricted: {exc}")

    return procs, services, errors
