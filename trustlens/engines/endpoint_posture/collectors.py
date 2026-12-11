"""Read-only Windows endpoint posture collectors (firewall, Defender, UAC, startup, tasks, services)."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from trustlens.engines.inspection.network import read_windows_firewall_profiles
from trustlens.platform.base import NOT_AVAILABLE_MSG


@dataclass
class CollectorResult:
    """Explicit outcome of a single read-only posture collector."""

    collector_id: str
    status: str  # "collected" | "partial" | "failed" | "not_available"
    data: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def collect_firewall_posture() -> CollectorResult:
    states, err = read_windows_firewall_profiles()
    if err == NOT_AVAILABLE_MSG:
        return CollectorResult("posture_firewall", "not_available", {}, [NOT_AVAILABLE_MSG])
    status = "partial" if (err and states) else ("failed" if err else "collected")
    return CollectorResult(
        "posture_firewall",
        status,
        {"profiles": states},
        [err] if err else [],
    )


def collect_defender_posture() -> CollectorResult:
    if sys.platform != "win32":
        return CollectorResult("posture_defender", "not_available", {}, [NOT_AVAILABLE_MSG])
    import winreg

    data: dict[str, Any] = {}
    errors: list[str] = []
    paths = [
        (
            "realtime_protection",
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            "DisableRealtimeMonitoring",
        ),
        (
            "policy_defender",
            r"SOFTWARE\Policies\Microsoft\Windows Defender",
            "DisableAntiSpyware",
        ),
    ]
    for label, subkey, value_name in paths:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as k:
                val, _ = winreg.QueryValueEx(k, value_name)
                data[label] = {value_name: int(val)}
        except FileNotFoundError:
            data[label] = {value_name: 0, "default_absent": True}
        except OSError as exc:
            errors.append(f"{label}: {exc}")

    status = "partial" if (errors and data) else ("failed" if errors else "collected")
    return CollectorResult("posture_defender", status, data, errors)


def collect_uac_posture() -> CollectorResult:
    if sys.platform != "win32":
        return CollectorResult("posture_uac", "not_available", {}, [NOT_AVAILABLE_MSG])
    import winreg

    subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as k:
            enable_lua, _ = winreg.QueryValueEx(k, "EnableLUA")
            consent_admin, _ = winreg.QueryValueEx(k, "ConsentPromptBehaviorAdmin")
            return CollectorResult(
                "posture_uac",
                "collected",
                {
                    "EnableLUA": int(enable_lua),
                    "ConsentPromptBehaviorAdmin": int(consent_admin),
                },
            )
    except OSError as exc:
        return CollectorResult("posture_uac", "failed", {}, [str(exc)])


def collect_startup_entries() -> CollectorResult:
    if sys.platform != "win32":
        return CollectorResult("posture_startup", "not_available", {}, [NOT_AVAILABLE_MSG])
    import winreg

    entries: list[dict[str, str]] = []
    errors: list[str] = []

    reg_locations = [
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    for hive_name, hive, subkey in reg_locations:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, idx)
                        entries.append(
                            {
                                "source": f"{hive_name}\\{subkey}",
                                "name": str(name),
                                "command": str(val),
                            }
                        )
                        idx += 1
                    except OSError:
                        break
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f"{hive_name}\\{subkey}: {exc}")

    # Startup folders (read-only filename enumeration)
    startup_dirs = [
        Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
        Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        / r"Microsoft\Windows\Start Menu\Programs\Startup",
    ]
    for sdir in startup_dirs:
        if sdir.exists() and sdir.is_dir():
            try:
                for item in sorted(sdir.iterdir()):
                    if item.name.lower() == "desktop.ini":
                        continue
                    entries.append(
                        {"source": str(sdir), "name": item.name, "command": str(item)}
                    )
            except OSError as exc:
                errors.append(f"{sdir}: {exc}")

    status = "partial" if errors else "collected"
    return CollectorResult("posture_startup", status, {"entries": entries}, errors)


def collect_scheduled_tasks() -> CollectorResult:
    if sys.platform != "win32":
        return CollectorResult("posture_tasks", "not_available", {}, [NOT_AVAILABLE_MSG])
    import winreg

    tasks: list[dict[str, str]] = []
    errors: list[str] = []
    tree_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, tree_key, 0, winreg.KEY_READ) as root:
            idx = 0
            while len(tasks) < 200:
                try:
                    subname = winreg.EnumKey(root, idx)
                    tasks.append({"task_name": subname, "source": "TaskCache\\Tree"})
                    idx += 1
                except OSError:
                    break
    except OSError as exc:
        errors.append(f"TaskCache read restricted: {exc}")

    status = "partial" if (errors and tasks) else ("failed" if errors else "collected")
    return CollectorResult("posture_tasks", status, {"tasks": tasks}, errors)


def collect_services_metadata() -> CollectorResult:
    if sys.platform != "win32":
        return CollectorResult("posture_services", "not_available", {}, [NOT_AVAILABLE_MSG])
    services: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict()
                services.append(
                    {
                        "name": info.get("name"),
                        "display_name": info.get("display_name"),
                        "status": info.get("status"),
                        "start_type": info.get("start_type"),
                        "binpath": info.get("binpath"),
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError) as exc:
                errors.append(str(exc))
    except (psutil.AccessDenied, OSError, RuntimeError) as exc:
        return CollectorResult("posture_services", "failed", {}, [str(exc)])

    status = "partial" if errors else "collected"
    return CollectorResult(
        "posture_services", status, {"services": services[:500]}, errors[:20]
    )
