"""Signed offline intelligence pack manager (Ed25519, monotonic version, transactional stage & rollback)."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)

from trustlens.core.schemas import SCHEMA_VERSION

MAX_PACK_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_PACK_FILES = 500
PACK_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class PackError(ValueError):
    """Raised when an intelligence pack fails validation, signature, expiry, or version checks."""


def _validate_pack_id(pack_id: str) -> str:
    """Reject pack identifiers that cannot safely be used as one directory name."""
    if (
        not isinstance(pack_id, str)
        or pack_id in {".", ".."}
        or PACK_ID_PATTERN.fullmatch(pack_id) is None
    ):
        raise PackError(
            "Invalid pack_id: use 1-128 letters, digits, dots, underscores, or hyphens; "
            "the first character must be a letter or digit"
        )
    return pack_id


def _parse_semver(version_str: str) -> tuple[int, ...]:
    parts = version_str.strip().lstrip("v").split(".")
    try:
        return tuple(int(p) for p in parts)
    except ValueError as exc:
        raise PackError(f"Invalid semantic version '{version_str}'") from exc


def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Serialize manifest deterministically for Ed25519 signing/verification."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_signed_pack(
    *,
    output_zip: Path,
    pack_id: str,
    pack_version: str,
    payload_files: dict[str, bytes],
    private_key: Ed25519PrivateKey,
    key_id: str = "default-key",
    expires_at: datetime | None = None,
    min_schema_version: str = "1.0.0",
    max_schema_version: str = "1.99.99",
) -> Path:
    """Helper to package and Ed25519-sign an offline intelligence pack archive."""
    pack_id = _validate_pack_id(pack_id)
    if expires_at is None:
        expires_at = datetime(2030, 1, 1, tzinfo=timezone.utc)

    file_hashes: dict[str, str] = {}
    for rel_path, content in sorted(payload_files.items()):
        file_hashes[rel_path] = hashlib.sha256(content).hexdigest()

    manifest = {
        "pack_id": pack_id,
        "pack_version": pack_version,
        "key_id": key_id,
        "min_schema_version": min_schema_version,
        "max_schema_version": max_schema_version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": expires_at.astimezone(timezone.utc).isoformat(),
        "files": file_hashes,
    }
    manifest_bytes = canonical_manifest_bytes(manifest)
    signature = private_key.sign(manifest_bytes)

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_bytes)
        zf.writestr("manifest.sig", signature.hex())
        for rel_path, content in sorted(payload_files.items()):
            zf.writestr(rel_path, content)
    return output_zip


def build_signed_json_pack(
    *,
    output_json: Path,
    pack_id: str,
    pack_version: str,
    payload_files: dict[str, bytes],
    private_key: Ed25519PrivateKey,
    key_id: str = "default-key",
    expires_at: datetime | None = None,
    min_schema_version: str = "1.0.0",
    max_schema_version: str = "1.99.99",
) -> Path:
    """Package and Ed25519-sign a single-file JSON intelligence pack bundle."""
    if expires_at is None:
        expires_at = datetime(2030, 1, 1, tzinfo=timezone.utc)

    file_hashes: dict[str, str] = {}
    encoded_files: dict[str, str] = {}
    for rel_path, content in sorted(payload_files.items()):
        file_hashes[rel_path] = hashlib.sha256(content).hexdigest()
        encoded_files[rel_path] = content.decode("utf-8")

    manifest = {
        "pack_id": pack_id,
        "pack_version": pack_version,
        "key_id": key_id,
        "min_schema_version": min_schema_version,
        "max_schema_version": max_schema_version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": expires_at.astimezone(timezone.utc).isoformat(),
        "files": file_hashes,
    }
    signature = private_key.sign(canonical_manifest_bytes(manifest))
    bundle = {
        "manifest": manifest,
        "signature": signature.hex(),
        "files": encoded_files,
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return output_json


@dataclass(frozen=True)
class InstalledPackInfo:
    pack_id: str
    pack_version: str
    active_dir: Path
    rollback_dir: Path | None
    installed_at: str
    expires_at: str
    signer_key_id: str = "default-key"
    source: str = ""


class PackManager:
    """Manages trusted external public keys, validation, staging, atomic activation, and rollback."""

    def __init__(
        self,
        *,
        packs_root: Path,
        trusted_public_keys: dict[str, Ed25519PublicKey],
        app_schema_version: str = SCHEMA_VERSION,
    ) -> None:
        self.packs_root = Path(packs_root)
        self.active_root = self.packs_root / "active"
        self.staging_root = self.packs_root / "staging"
        self.rollback_root = self.packs_root / "rollback"
        self.state_file = self.packs_root / "packs_state.json"
        self.trusted_public_keys = dict(trusted_public_keys)
        self.app_schema_version = app_schema_version

        for d in (self.active_root, self.staging_root, self.rollback_root):
            d.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_key_dir(
        cls,
        *,
        packs_root: Path,
        trusted_keys_dir: Path,
        app_schema_version: str = SCHEMA_VERSION,
    ) -> PackManager:
        keys: dict[str, Ed25519PublicKey] = {}
        if trusted_keys_dir.exists():
            for pem_file in sorted(trusted_keys_dir.glob("*.pem")):
                loaded = load_pem_public_key(pem_file.read_bytes())
                if isinstance(loaded, Ed25519PublicKey):
                    keys[pem_file.stem] = loaded
        return cls(
            packs_root=packs_root,
            trusted_public_keys=keys,
            app_schema_version=app_schema_version,
        )

    def _load_state_checked(self) -> tuple[dict[str, Any], str | None]:
        if not self.state_file.exists():
            return {"packs": {}}, None
        try:
            raw = self.state_file.read_text(encoding="utf-8")
            parsed = json.loads(raw)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return {"packs": {}}, f"Pack state file is unreadable or corrupt: {exc}"
        if not isinstance(parsed, dict) or not isinstance(parsed.get("packs"), dict):
            return {"packs": {}}, "Pack state file has invalid schema (expected object with 'packs' map)"
        return parsed, None

    def _load_state(self) -> dict[str, Any]:
        state, err = self._load_state_checked()
        if err is not None:
            raise PackError(err)
        return state

    def _save_state(self, state: dict[str, Any]) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        tmp.replace(self.state_file)

    def _validate_archive_paths(self, zf: zipfile.ZipFile) -> None:
        infos = zf.infolist()
        if len(infos) > MAX_PACK_FILES:
            raise PackError(f"Pack exceeds max file count ({MAX_PACK_FILES})")
        total_size = 0
        for info in infos:
            norm = info.filename.replace("\\", "/")
            if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":") or ".." in PurePosixPath(norm).parts:
                raise PackError(f"Unsafe path traversal entry in pack: {info.filename}")
            # A pack may never ship trust anchor keys (.pem/.pub)
            lower = norm.lower()
            if lower.endswith(".pem") or lower.endswith(".pub") or "trust_anchor" in lower:
                raise PackError(f"Packs may never contain trust anchor or key files: {info.filename}")
            total_size += info.file_size
            if total_size > MAX_PACK_SIZE_BYTES:
                raise PackError("Pack uncompressed size exceeds bound")

    def _read_pack_bundle(
        self, pack_path: Path
    ) -> tuple[dict[str, Any], str, dict[str, bytes]]:
        """Read either a .zip archive or a .json signed bundle safely into memory."""
        if pack_path.stat().st_size > MAX_PACK_SIZE_BYTES:
            raise PackError("Pack file exceeds maximum size bound")

        if pack_path.suffix.lower() == ".json":
            try:
                raw_bundle = json.loads(pack_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise PackError(f"Malformed JSON pack bundle: {exc}") from exc
            if not isinstance(raw_bundle, dict):
                raise PackError("JSON pack bundle must be an object")
            manifest = raw_bundle.get("manifest")
            sig_hex = raw_bundle.get("signature")
            files_obj = raw_bundle.get("files")
            if (
                not isinstance(manifest, dict)
                or not isinstance(sig_hex, str)
                or not isinstance(files_obj, dict)
            ):
                raise PackError("JSON pack missing manifest, signature, or files")
            payload_map: dict[str, bytes] = {}
            for rel_path, content in files_obj.items():
                norm = str(rel_path).replace("\\", "/")
                if (
                    norm.startswith("/")
                    or (len(norm) >= 2 and norm[1] == ":")
                    or ".." in PurePosixPath(norm).parts
                ):
                    raise PackError(f"Unsafe path traversal entry in pack: {rel_path}")
                lower = norm.lower()
                if lower.endswith(".pem") or lower.endswith(".pub") or "trust_anchor" in lower:
                    raise PackError(f"Packs may never contain trust anchor or key files: {rel_path}")
                payload_map[rel_path] = (
                    content.encode("utf-8")
                    if isinstance(content, str)
                    else json.dumps(content).encode("utf-8")
                )
            return manifest, sig_hex.strip(), payload_map

        try:
            with zipfile.ZipFile(pack_path, "r") as zf:
                self._validate_archive_paths(zf)
                names = set(zf.namelist())
                if "manifest.json" not in names or "manifest.sig" not in names:
                    raise PackError("Pack missing manifest.json or manifest.sig")
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                sig_hex = zf.read("manifest.sig").decode("utf-8").strip()
                payload_map = {
                    name: zf.read(name)
                    for name in names
                    if name not in ("manifest.json", "manifest.sig")
                }
                return manifest, sig_hex, payload_map
        except zipfile.BadZipFile as exc:
            raise PackError(f"Invalid pack archive: {exc}") from exc

    def import_pack(
        self,
        pack_zip: Path,
        *,
        now: datetime | None = None,
        parsed_bundle: tuple[dict[str, Any], str, dict[str, bytes]] | None = None,
        source_label: str | None = None,
    ) -> InstalledPackInfo:
        """Validate -> Stage -> Atomic Activate (retaining rollback).

        API callers pass ``parsed_bundle`` produced by the isolated parser worker;
        direct local tooling may omit it and use the bounded compatibility reader.
        """
        current_time = now or datetime.now(timezone.utc)
        if parsed_bundle is None:
            if not pack_zip.exists() or not pack_zip.is_file():
                raise PackError(f"Pack archive does not exist: {pack_zip}")
            manifest, sig_hex, payload_map = self._read_pack_bundle(pack_zip)
        else:
            manifest, sig_hex, payload_map = parsed_bundle
            if not isinstance(manifest, dict) or not isinstance(sig_hex, str) or not isinstance(payload_map, dict):
                raise PackError("Isolated parser returned an invalid pack bundle")

        # Reject packs attempting to inject trust anchors in manifest
        if any(k in manifest for k in ("public_key", "trusted_keys", "trust_anchor")):
            raise PackError("Pack manifest may not declare its own trust anchor")

        key_id = manifest.get("key_id", "default-key")
        pubkey = self.trusted_public_keys.get(key_id)
        if pubkey is None:
            raise PackError(f"Untrusted or unknown signing key_id '{key_id}'")

        try:
            pubkey.verify(bytes.fromhex(sig_hex), canonical_manifest_bytes(manifest))
        except (ValueError, InvalidSignature) as exc:
            raise PackError("Ed25519 signature verification failed") from exc

        # Check expiration
        expires_raw = manifest.get("expires_at")
        if not expires_raw:
            raise PackError("Pack manifest missing expires_at")
        expires_dt = datetime.fromisoformat(expires_raw)
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
        if expires_dt <= current_time:
            raise PackError(f"Pack expired at {expires_dt.isoformat()}")

        # Check schema compatibility
        app_ver = _parse_semver(self.app_schema_version)
        min_ver = _parse_semver(str(manifest.get("min_schema_version", "1.0.0")))
        max_ver = _parse_semver(str(manifest.get("max_schema_version", "1.99.99")))
        if not (min_ver <= app_ver <= max_ver):
            raise PackError(
                f"Schema mismatch: app {self.app_schema_version} not in [{manifest.get('min_schema_version')}, {manifest.get('max_schema_version')}]"
            )

        pack_id = _validate_pack_id(manifest.get("pack_id"))
        new_ver_str = str(manifest["pack_version"])
        new_ver = _parse_semver(new_ver_str)

        state = self._load_state()
        prev = state["packs"].get(pack_id)
        if prev is not None:
            prev_ver = _parse_semver(prev["pack_version"])
            if new_ver <= prev_ver:
                raise PackError(
                    f"Version monotonicity violation for '{pack_id}': "
                    f"{new_ver_str} <= active {prev['pack_version']}"
                )

        # Verify every payload file hash & stage
        expected_files: dict[str, str] = manifest.get("files", {})
        stage_dir = self.staging_root / f"{pack_id}-{new_ver_str}"
        if stage_dir.exists():
            shutil.rmtree(stage_dir)
        stage_dir.mkdir(parents=True, exist_ok=True)

        try:
            for rel_path, expected_hash in expected_files.items():
                if rel_path not in payload_map:
                    raise PackError(f"Missing payload file '{rel_path}' listed in manifest")
                data = payload_map[rel_path]
                actual_hash = hashlib.sha256(data).hexdigest()
                if actual_hash != expected_hash.lower():
                    raise PackError(f"Content hash mismatch for '{rel_path}'")
                out_file = stage_dir / rel_path
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_bytes(data)

            # Atomic swap: active -> rollback, staged -> active
            active_dir = self.active_root / pack_id
            rb_dir = self.rollback_root / pack_id
            if active_dir.exists():
                if rb_dir.exists():
                    shutil.rmtree(rb_dir)
                shutil.move(str(active_dir), str(rb_dir))
            shutil.move(str(stage_dir), str(active_dir))
        except Exception:
            if stage_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)
            raise

        prev_record = state["packs"].get(pack_id)
        source_label = Path(source_label or pack_zip.name or str(pack_zip)).name
        state["packs"][pack_id] = {
            "pack_id": pack_id,
            "pack_version": new_ver_str,
            "previous_version": prev_record["pack_version"] if prev_record else None,
            "active_dir": str(active_dir),
            "rollback_dir": str(rb_dir) if rb_dir.exists() else None,
            "installed_at": current_time.isoformat(),
            "expires_at": expires_dt.isoformat(),
            "signer_key_id": str(key_id),
            "source": source_label,
        }
        self._save_state(state)
        return InstalledPackInfo(
            pack_id=pack_id,
            pack_version=new_ver_str,
            active_dir=active_dir,
            rollback_dir=rb_dir if rb_dir.exists() else None,
            installed_at=current_time.isoformat(),
            expires_at=expires_dt.isoformat(),
            signer_key_id=str(key_id),
            source=source_label,
        )

    def rollback(self, pack_id: str) -> InstalledPackInfo:
        """Restore the previously active version of pack_id from rollback."""
        pack_id = _validate_pack_id(pack_id)
        state = self._load_state()
        entry = state["packs"].get(pack_id)
        if not entry or not entry.get("previous_version"):
            raise PackError(f"No rollback snapshot available for '{pack_id}'")

        active_dir = Path(entry["active_dir"])
        rb_dir = Path(entry["rollback_dir"]) if entry.get("rollback_dir") else None
        if rb_dir is None or not rb_dir.exists():
            raise PackError(f"Rollback directory missing for '{pack_id}'")

        tmp_dir = self.staging_root / f"rb_{pack_id}"
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        if active_dir.exists():
            shutil.move(str(active_dir), str(tmp_dir))
        shutil.move(str(rb_dir), str(active_dir))
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)

        restored_ver = str(entry["previous_version"])
        entry["pack_version"] = restored_ver
        entry["previous_version"] = None
        entry["rollback_dir"] = None
        self._save_state(state)
        return InstalledPackInfo(
            pack_id=pack_id,
            pack_version=restored_ver,
            active_dir=active_dir,
            rollback_dir=None,
            installed_at=entry["installed_at"],
            expires_at=entry["expires_at"],
        )

    def get_active_pack_dir(self, pack_id: str) -> tuple[Path, str] | None:
        try:
            pack_id = _validate_pack_id(pack_id)
        except PackError:
            return None
        state, err = self._load_state_checked()
        if err is not None:
            return None
        entry = state["packs"].get(pack_id)
        if not isinstance(entry, dict) or not entry.get("active_dir") or not entry.get("pack_version"):
            return None
        p = Path(str(entry["active_dir"]))
        if not p.is_dir():
            return None
        return p, str(entry["pack_version"])

    def get_status_report(self) -> dict[str, Any]:
        """Return authoritative on-disk pack status with explicit inconsistency reporting."""
        state, state_error = self._load_state_checked()
        errors: list[str] = []
        if state_error is not None:
            errors.append(state_error)

        installed: list[dict[str, Any]] = []
        unavailable: list[dict[str, Any]] = []

        for key_id, entry in sorted(state.get("packs", {}).items(), key=lambda kv: str(kv[0])):
            if not isinstance(entry, dict):
                errors.append(f"Pack entry '{key_id}' is malformed (expected object)")
                continue
            pack_id = str(entry.get("pack_id") or key_id)
            pack_ver = str(entry.get("pack_version") or "")
            raw_dir = entry.get("active_dir")
            if not pack_ver or not raw_dir:
                errors.append(f"Pack '{pack_id}' entry is missing required version or active_dir")
                unavailable.append({**entry, "pack_id": pack_id, "status": "inconsistent_entry"})
                continue

            active_dir = Path(str(raw_dir))
            if not active_dir.is_dir():
                errors.append(f"Pack '{pack_id}' ({pack_ver}) directory missing on disk: {active_dir}")
                unavailable.append({**entry, "pack_id": pack_id, "status": "missing_on_disk"})
                continue

            try:
                _parse_semver(pack_ver)
            except PackError as exc:
                errors.append(f"Pack '{pack_id}' has invalid version '{pack_ver}': {exc}")
                unavailable.append({**entry, "pack_id": pack_id, "status": "invalid_version"})
                continue

            cve_feed_path = active_dir / "cve_feed.json"
            has_cve_feed = False
            cve_feed_valid = False
            if cve_feed_path.exists():
                if not cve_feed_path.is_file():
                    errors.append(f"Pack '{pack_id}' cve_feed.json is not a regular file")
                else:
                    try:
                        raw_cve = json.loads(cve_feed_path.read_text(encoding="utf-8"))
                        records = raw_cve.get("cves") if isinstance(raw_cve, dict) else raw_cve
                        if not isinstance(records, list):
                            errors.append(f"Pack '{pack_id}' cve_feed.json must contain a list of CVEs")
                        else:
                            has_cve_feed = True
                            cve_feed_valid = True
                    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                        errors.append(f"Pack '{pack_id}' cve_feed.json is unreadable or corrupt: {exc}")

            installed.append(
                {
                    **entry,
                    "pack_id": pack_id,
                    "pack_version": pack_ver,
                    "signer_key_id": str(entry.get("signer_key_id") or "unknown"),
                    "source": str(entry.get("source") or active_dir.name),
                    "has_cve_feed": has_cve_feed,
                    "cve_feed_valid": cve_feed_valid,
                    "status": "active",
                }
            )

        return {
            "installed_packs": installed,
            "unavailable_packs": unavailable,
            "state_errors": errors,
            "consistent": len(errors) == 0,
            "authoritative_source": "pack_manager",
        }

    def select_active_cve_pack(self) -> tuple[tuple[Path, str, str] | None, int, list[str]]:
        """Select active CVE feed deterministically by highest semantic pack_version then pack_id."""
        report = self.get_status_report()
        candidates: list[tuple[tuple[int, ...], str, Path, str]] = []
        for entry in report["installed_packs"]:
            if not (entry.get("has_cve_feed") and entry.get("cve_feed_valid")):
                continue
            ver_str = str(entry["pack_version"])
            ver_tuple = _parse_semver(ver_str)
            padded_ver = ver_tuple + (0,) * max(0, 4 - len(ver_tuple))
            candidates.append(
                (
                    padded_ver,
                    str(entry["pack_id"]),
                    Path(str(entry["active_dir"])),
                    ver_str,
                )
            )
        if not candidates:
            return None, 0, list(report["state_errors"])
        # Highest semantic version wins; break version ties deterministically by pack_id ascending.
        candidates.sort(key=lambda item: (tuple(-x for x in item[0]), item[1]))
        _, pack_id, active_dir, ver_str = candidates[0]
        return (active_dir, pack_id, ver_str), len(candidates), list(report["state_errors"])

    def list_installed(self) -> list[dict[str, Any]]:
        return list(self.get_status_report()["installed_packs"])
