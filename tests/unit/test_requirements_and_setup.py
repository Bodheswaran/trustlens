"""Tests verifying requirements files stay in sync with pyproject.toml and setup scripts parse cleanly."""

from __future__ import annotations

import importlib
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _parse_req_lines(path: Path) -> set[str]:
    entries: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entries.add(line)
    return entries


def test_requirements_match_pyproject_toml():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    runtime_expected = {dep.strip() for dep in project["dependencies"]}
    dev_expected = {dep.strip() for dep in project["optional-dependencies"]["dev"]}

    req_file = ROOT / "requirements.txt"
    req_dev_file = ROOT / "requirements-dev.txt"
    assert req_file.exists()
    assert req_dev_file.exists()

    req_lines = _parse_req_lines(req_file)
    req_dev_lines = _parse_req_lines(req_dev_file)

    assert runtime_expected <= req_lines
    assert "-r requirements.txt" in req_dev_lines
    assert dev_expected <= req_dev_lines


def test_setup_launch_scripts_exist_and_parse_cleanly():
    for rel in (
        "Setup_TrustLens.bat",
        "Start_TrustLens.bat",
        "scripts/setup_env.ps1",
        "scripts/build_wheelhouse.ps1",
        "scripts/launch_app.ps1",
    ):
        assert (ROOT / rel).exists(), rel

    setup_text = (ROOT / "scripts" / "setup_env.ps1").read_text(encoding="utf-8")
    assert "requirements.txt" in setup_text
    assert "requirements-dev.txt" in setup_text
    assert "ensurepip" in setup_text
    assert "winget" in setup_text

    if sys.platform == "win32":
        ps_check = (
            "$errs = $null; "
            "foreach ($p in @('scripts/setup_env.ps1','scripts/build_wheelhouse.ps1','scripts/launch_app.ps1')) { "
            "[void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $p), [ref]$null, [ref]$errs); "
            "if ($errs.Count -gt 0) { throw ($errs | Out-String) } "
            "}"
        )
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_check],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr or res.stdout


def test_core_runtime_modules_importable():
    for mod in (
        "cryptography",
        "fastapi",
        "oletools",
        "pefile",
        "psutil",
        "pydantic",
        "pypdf",
        "yaml",
        "uvicorn",
        "yara_x",
        "tkinter",
        "trustlens",
    ):
        assert importlib.import_module(mod) is not None
