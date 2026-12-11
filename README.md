# TrustLens — Offline Endpoint Security & Investigation Workstation

**TrustLens** is an offline-first, deterministic, strictly read-only endpoint security and investigation workstation for Windows 10/11 (with explicit `"not available on this platform"` reporting on unsupported operating systems).

> **"This tool is a second opinion, not a guarantee. It checks for known threats and risky traits only."**

---

## Product Preview

<p align="center">
  <img src="images/TS%20%281%29.png" alt="TrustLens inspection workspace with its aurora light interface" width="960" />
</p>

<p align="center"><em>Inspect local files and endpoint signals with an offline, read-only workflow.</em></p>

### Screenshots

<table>
  <tr>
    <td align="center"><img src="images/TS%20%282%29.png" alt="Available TrustLens inspection lenses" width="480" /><br /><sub>Inspection lenses</sub></td>
    <td align="center"><img src="images/TS%20%283%29.png" alt="Cases and cross-scan timeline workspace" width="480" /><br /><sub>Cases and timeline</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="images/TS%20%284%29.png" alt="SBOM supply-chain inspection screen" width="480" /><br /><sub>SBOM inspection</sub></td>
    <td align="center"><img src="images/TS%20%285%29.png" alt="Compliance evidence mapping screen" width="480" /><br /><sub>Compliance evidence mapping</sub></td>
  </tr>
</table>

---

## Core Invariants
1. **100% Offline Core:** Zero cloud APIs, telemetry, external CDNs, or background network calls.
2. **Deterministic Only (No Runtime AI):** All verdicts, dual scores, stories, CVE matches, and compliance mappings use deterministic Python rules, pre-compiled YARA-X, and versioned YAML templates.
3. **Strict Read-Only Posture:** Never deletes, quarantines, modifies, executes, or blocks scanned files, processes, services, or OS settings.
4. **Zero Execution Guarantee:** Untrusted file bytes are never parsed in the FastAPI main process; parsing runs inside a warm pool of 2–4 isolated worker subprocesses (`trustlens/workers/parser_worker.py`).
5. **Epistemic Honesty:** Uses four mutually exclusive verdicts (`cannot_inspect`, `verified_source`, `no_known_threats`, `unverified`), never `"safe"`, `"clean"`, or `"guaranteed secure"`.

---

## Architecture

<p align="center">
  <img src="images/Architechture.png" alt="TrustLens offline endpoint security workstation system architecture" width="100%" />
</p>

---

## Installation & Launch

### Option A: One-Click Auto-Setup & Dependency Download (Fresh Windows Machine)
**Double-click** [Setup_TrustLens.bat](Setup_TrustLens.bat) in Windows Explorer, or run:
```powershell
.\scripts\setup_env.ps1 -IncludeDev
```
This automatically checks/installs Python 3.11+ (via `winget` if missing), creates `.venv`, bootstraps `pip`/`setuptools`/`wheel`, downloads & installs everything in [requirements.txt](requirements.txt) and [requirements-dev.txt](requirements-dev.txt) (or uses `dist/wheelhouse` if already present), verifies core imports + file picker support, and initializes the fast read-only baseline hash index.

### Option B: Build & Install Offline Wheelhouse (Air-Gapped Machine)
1. On a connected build host, download all wheels into `dist/wheelhouse`:
```powershell
.\scripts\build_wheelhouse.ps1
```
2. Copy the folder to the air-gapped Windows 10/11 machine and install offline:
```powershell
.\scripts\setup_env.ps1 -Offline -IncludeDev
```
Or manually with `pip`:
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --no-index --find-links=dist\wheelhouse -r requirements.txt
.\.venv\Scripts\python.exe -m pip install --no-index --no-deps --no-build-isolation -e .
```

### 3. Optional: Index Clean OS Baseline
```powershell
.\.venv\Scripts\python.exe scripts\build_baseline.py --output data\catalog\known_good.sqlite --max-files 300
```

### 4. Launch Local Workstation
**Double-click** [Start_TrustLens.bat](Start_TrustLens.bat) in Windows Explorer, or run from PowerShell:
```powershell
.\scripts\launch_app.ps1
```
This binds Uvicorn strictly to `127.0.0.1` on an ephemeral port, generates a cryptographic per-session token passed via URL fragment (`#token=...`), and opens Microsoft Edge in frameless `--app` mode with native **Choose File…** / **Choose Folder…** popups and double-click scan shortcuts.

---

## Claims, Limits & Known Limitations
- See [Claims and Limits](docs/security/claims_and_limits.md) and [Threat Model](docs/security/threat_model.md).
- **Worker Isolation Note:** Windows Job Objects provide memory caps, UI restrictions, and `KILL_ON_JOB_CLOSE` lifecycle controls; they are **not** a full OS kernel sandbox. When running non-elevated, restricted token creation falls back to standard `Popen` + Job Object controls (logged explicitly).
- **Offline Authenticode Note:** `WinVerifyTrust` runs with `WTD_REVOKE_NONE` and `WTD_CACHE_ONLY_URL_RETRIEVAL` so zero network CRL/OCSP requests occur.
- **Compliance & CVE Honesty:** Offline CVE matching does **not** prove runtime exploitability, and CIS/NIST CSF/ISO 27001 mapping is technical evidence mapping, never formal certification.

---

## Recorded Benchmark Results (`benchmark/run_benchmark.py`)
The reproducible showcase and 20-file synthetic clean set were measured on Windows 11 with Python 3.14.3, 12 logical CPUs, and 16,121 MB system memory. Results are from the current run recorded in [benchmark/results/latest_benchmark.json](benchmark/results/latest_benchmark.json) (2026-12-11 UTC):
- **Overall median scan time (7-case showcase + 20-file clean set):** `14.12 ms`
- **Clean-set (20 files) median scan time:** `13.47 ms`
- **Clean-set false positives:** `0 / 20`
- **Main process RSS after scan:** `56.81 MB`
- **Peak process-tree RSS:** `200.2 MB` (sampled every 20 ms; includes worker processes)

These timings depend on hardware, OS state, and signature verification. The generated PE/PDF/text/archive inputs are synthetic; the optional `verified_source` row uses the local Windows `explorer.exe` when present. A zero false-positive count applies only to the small synthetic clean set, not to general use.

| Showcase Case | Lens | Expected Verdict | Actual Verdict | Time (ms) |
| --- | --- | --- | --- | --- |
| `verified_source` (`explorer.exe`) | `download` | `verified_source` | `verified_source` | `1420.77` |
| `no_known_threats_pdf` | `document` | `no_known_threats` | `no_known_threats` | `618.99` |
| `no_known_threats_txt` | `download` | `no_known_threats` | `no_known_threats` | `22.23` |
| `unverified_double_ext` (`.pdf.exe`) | `download` | `unverified` | `unverified` | `174.04` |
| `cannot_inspect_packed` | `download` | `cannot_inspect` | `cannot_inspect` | `73.42` |
| `cannot_inspect_zip_bomb` | `download` | `cannot_inspect` | `cannot_inspect` | `20.13` |
| `cannot_inspect_encrypted_pdf` | `document` | `cannot_inspect` | `cannot_inspect` | `574.69` |

---

## Running Tests
```powershell
.\.venv\Scripts\pytest.exe -q
```
Project SBOM is included at [trustlens.cdx.json](trustlens.cdx.json).
