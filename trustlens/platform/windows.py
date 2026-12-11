"""Windows 10/11 read-only platform adapter (WinVerifyTrust offline + Zone.Identifier ADS)."""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

from trustlens.platform.base import (
    NOT_AVAILABLE_MSG,
    AuthenticodeResult,
    MotWInfo,
    PlatformAdapter,
)

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    from ctypes import wintypes

    WTD_UI_NONE = 2
    WTD_REVOKE_NONE = 0
    WTD_CHOICE_FILE = 1
    WTD_STATEACTION_VERIFY = 0x00000001
    WTD_STATEACTION_CLOSE = 0x00000002
    WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000  # Strict offline: zero network CRL/AIA calls

    TRUST_E_NOSIGNATURE = 0x800B0100
    TRUST_E_PROVIDER_UNKNOWN = 0x800B0001
    TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003
    TRUST_E_EXPLICIT_DISTRUST = 0x800B0111
    TRUST_E_SUBJECT_NOT_TRUSTED = 0x800B0004
    CRYPT_E_SECURITY_SETTINGS = 0x80092026
    TRUST_E_BAD_DIGEST = 0x80096010

    FILE_ATTRIBUTE_HIDDEN = 0x2
    FILE_ATTRIBUTE_SYSTEM = 0x4

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    # WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.POINTER(GUID)),
        ]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    _wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
    _wintrust.WinVerifyTrust.argtypes = [
        wintypes.HWND,
        ctypes.POINTER(GUID),
        ctypes.c_void_p,
    ]
    _wintrust.WinVerifyTrust.restype = wintypes.LONG

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetFileAttributesW.restype = wintypes.DWORD


def _verify_single_winverifytrust(path: Path) -> AuthenticodeResult:
    """Verify Authenticode signature offline via Win32 WinVerifyTrust."""
    if not IS_WINDOWS:
        return AuthenticodeResult(status="not_available", message=NOT_AVAILABLE_MSG)
    if not path.exists() or not path.is_file():
        return AuthenticodeResult(status="error", message="File does not exist")

    file_info = WINTRUST_FILE_INFO(
        cbStruct=ctypes.sizeof(WINTRUST_FILE_INFO),
        pcwszFilePath=str(path),
        hFile=None,
        pgKnownSubject=None,
    )
    trust_data = WINTRUST_DATA(
        cbStruct=ctypes.sizeof(WINTRUST_DATA),
        pPolicyCallbackData=None,
        pSIPClientData=None,
        dwUIChoice=WTD_UI_NONE,
        fdwRevocationChecks=WTD_REVOKE_NONE,
        dwUnionChoice=WTD_CHOICE_FILE,
        pFile=ctypes.pointer(file_info),
        dwStateAction=WTD_STATEACTION_VERIFY,
        hWVTStateData=None,
        pwszURLReference=None,
        dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext=0,
        pSignatureSettings=None,
    )

    action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2
    rc = _wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(trust_data))
    code = rc & 0xFFFFFFFF

    # Always close WinVerifyTrust state handle
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE
    _wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(trust_data))

    if code == 0:
        return AuthenticodeResult(
            status="valid",
            signer_subject=None,
            error_code=0,
            message="Authenticode signature verified offline (revocation check skipped offline).",
        )
    if code == TRUST_E_NOSIGNATURE:
        return AuthenticodeResult(
            status="unsigned",
            signer_subject=None,
            error_code=code,
            message="No embedded or catalog Authenticode signature found.",
        )
    if code in (TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN):
        return AuthenticodeResult(
            status="not_applicable",
            signer_subject=None,
            error_code=code,
            message="File format does not carry an Authenticode signature container.",
        )
    return AuthenticodeResult(
        status="invalid_signature",
        signer_subject=None,
        error_code=code,
        message=f"Authenticode verification failed (0x{code:08x}).",
    )


class WindowsPlatformAdapter(PlatformAdapter):
    """Windows 10/11 read-only adapter."""

    platform_name = "windows"

    def verify_authenticode_batch(self, paths: list[Path]) -> dict[str, AuthenticodeResult]:
        return {str(p): _verify_single_winverifytrust(p) for p in paths}

    def read_motw_zone(self, path: Path) -> MotWInfo:
        if not IS_WINDOWS:
            return MotWInfo(status="not_available", message=NOT_AVAILABLE_MSG)
        ads_path = Path(f"{path}:Zone.Identifier")
        try:
            text = ads_path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return MotWInfo(status="absent", message="No Zone.Identifier ADS present")
        except OSError as exc:
            return MotWInfo(status="error", message=f"Could not read Zone.Identifier: {exc}")

        fields: dict[str, str] = {}
        for line in text.splitlines():
            line = line.strip()
            if "=" in line:
                k, v = line.split("=", 1)
                fields[k.strip()] = v.strip()

        zone_id: int | None = None
        if "ZoneId" in fields:
            try:
                zone_id = int(fields["ZoneId"])
            except ValueError:
                zone_id = None

        return MotWInfo(
            status="present",
            zone_id=zone_id,
            referrer_url=fields.get("ReferrerUrl"),
            host_url=fields.get("HostUrl"),
            raw_fields=fields,
            message="Zone.Identifier ADS parsed",
        )

    def is_hidden_or_system(self, path: Path) -> tuple[bool, bool, str]:
        if not IS_WINDOWS:
            return (False, False, NOT_AVAILABLE_MSG)
        attrs = _kernel32.GetFileAttributesW(str(path))
        if attrs == 0xFFFFFFFF:
            return (False, False, "Could not query file attributes")
        return (
            bool(attrs & FILE_ATTRIBUTE_HIDDEN),
            bool(attrs & FILE_ATTRIBUTE_SYSTEM),
            "ok",
        )
