"""Native OS File/Folder Explorer picker dialog helper (tkinter.filedialog).

Runs in a short-lived subprocess so Windows STA/COM state never conflicts
with Uvicorn threads, and only returns the chosen filesystem path without
reading or parsing any target file bytes.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Literal

PICKER_FILTERS: dict[str, list[tuple[str, str]]] = {
    "download": [
        ("Executables & Archives", "*.exe *.dll *.sys *.msi *.zip *.ps1 *.bat *.cmd *.vbs *.js"),
        ("All files", "*.*"),
    ],
    "document": [
        ("Documents", "*.pdf *.doc *.docx *.docm *.xls *.xlsx *.xlsm *.ppt *.pptx *.pptm *.rtf"),
        ("All files", "*.*"),
    ],
    "sbom": [
        ("SBOM JSON", "*.json"),
        ("All files", "*.*"),
    ],
    "pack": [
        ("Signed Intelligence Packs", "*.zip *.json"),
        ("All files", "*.*"),
    ],
    "all": [
        ("All files", "*.*"),
    ],
}


def open_native_dialog(
    *,
    kind: Literal["file", "folder"],
    lens: str = "all",
) -> dict[str, object]:
    """Open a topmost native Explorer picker and return {'cancelled': bool, 'path': str|None}."""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
        root.update()
        if kind == "folder":
            selected = filedialog.askdirectory(
                parent=root,
                title="TrustLens — Choose Folder to Inspect",
                mustexist=True,
            )
        else:
            filetypes = PICKER_FILTERS.get(lens, PICKER_FILTERS["all"])
            selected = filedialog.askopenfilename(
                parent=root,
                title="TrustLens — Choose File to Inspect",
                filetypes=filetypes,
            )
    finally:
        root.destroy()

    if not selected:
        return {"cancelled": True, "path": None}
    return {"cancelled": False, "path": str(Path(selected))}


def run_picker_subprocess(
    *,
    kind: Literal["file", "folder"],
    lens: str = "all",
    timeout_seconds: float = 120.0,
) -> dict[str, object]:
    """Invoke the native file/folder picker in a clean subprocess."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "trustlens.api.file_picker",
            "--kind",
            kind,
            "--lens",
            lens,
        ],
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"Picker exited with code {proc.returncode}")
    return json.loads(proc.stdout.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description="TrustLens native file/folder picker")
    parser.add_argument("--kind", choices=["file", "folder"], required=True)
    parser.add_argument("--lens", default="all")
    args = parser.parse_args()
    result = open_native_dialog(kind=args.kind, lens=args.lens)
    sys.stdout.write(json.dumps(result) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
