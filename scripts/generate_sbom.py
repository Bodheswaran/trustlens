"""Generate CycloneDX 1.5 SBOM (trustlens.cdx.json) with root version/PURL and real package licenses."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from trustlens.engines.sbom.analyzer import export_cyclonedx_json


def _lookup_package_license(pkg_name: str) -> list[str]:
    """Read License-Expression or License metadata from installed PyPI distribution."""
    try:
        meta = importlib_metadata.metadata(pkg_name)
    except importlib_metadata.PackageNotFoundError:
        return []

    lic_expr = (meta.get("License-Expression") or "").strip()
    if lic_expr and lic_expr.upper() != "UNKNOWN":
        return [lic_expr]

    lic_field = (meta.get("License") or "").strip()
    if lic_field and lic_field.upper() != "UNKNOWN" and len(lic_field) <= 80 and "\n" not in lic_field:
        return [lic_field]

    # Fallback: parse License :: OSI Approved :: ... classifiers
    for cls in meta.get_all("Classifier") or []:
        if cls.startswith("License :: OSI Approved :: "):
            return [cls.split("License :: OSI Approved :: ", 1)[1].strip()]
    return []


def generate_project_sbom(
    *,
    pyproject_path: Path = ROOT / "pyproject.toml",
    output_path: Path = ROOT / "trustlens.cdx.json",
) -> Path:
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data["project"]
    root_name = str(project["name"])
    root_version = str(project["version"])
    root_purl = f"pkg:pypi/{root_name}@{root_version}"
    project_license = project.get("license")
    root_licenses = (
        [str(project_license)]
        if isinstance(project_license, str) and project_license.strip()
        else []
    )

    deps = list(project.get("dependencies", [])) + list(
        project.get("optional-dependencies", {}).get("dev", [])
    )
    components = []
    dep_refs: list[str] = []
    for spec in deps:
        if "==" in spec:
            name, version = spec.split("==", 1)
        else:
            name, version = spec, ""
        name = name.strip()
        version = version.strip()
        ref_id = f"{name}@{version}" if version else name
        dep_refs.append(ref_id)
        components.append(
            {
                "ref_id": ref_id,
                "name": name,
                "version": version or None,
                "purl": f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}",
                "licenses": _lookup_package_license(name),
            }
        )

    root_ref = f"{root_name}@{root_version}"
    sbom_text = export_cyclonedx_json(
        document_name=root_name,
        components=components,
        edges={root_ref: dep_refs},
        root_version=root_version,
        root_purl=root_purl,
        root_licenses=root_licenses,
    )
    output_path.write_text(sbom_text, encoding="utf-8")
    return output_path


if __name__ == "__main__":
    out = generate_project_sbom()
    print(f"Generated {out}")
