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

```text
+-------------------------------------------------------------------+
| Vanilla HTML/CSS/JS UI (Zero CDNs, CSP-hardened)                  |
| Simple View (default) <---> Technical View                        |
+---------------------------------+---------------------------------+
                                  | 127.0.0.1 + Random Token + Origin/Host Check
+---------------------------------v---------------------------------+
| FastAPI Local Server (trustlens/api/)                             |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
| Core Orchestration (trustlens/core/orchestration/)                |
| - 5-Step Verdict Precedence & Dual Scoring (modified vs malicious)|
| - Gates G1-G6, ATT&CK Stories (max 3), YAML Trace Cards           |
+------+--------------------------+--------------------------+------+
       |                          |                          |
+------v--------+        +--------v--------+        +--------v--------+
| Warm Worker   |        | Platform        |        | SQLite WAL +    |
| Pool (2-4)    |        | Adapters        |        | HTML/JSON       |
| Windows Job   |        | WinVerifyTrust  |        | Dossier Export  |
| Object + Pipe |        | + Zone.ID ADS   |        |                 |
+------+--------+        +-----------------+        +-----------------+
       |
+------v------------------------------------------------------------+
| Engines (v1 -> v2 -> v3)                                          |
| v1: Download (DL-001..011), Document (DOC-001..008),              |
|     Folder (FOL-001..007), Network (NET-001..006)                 |
| v2: Endpoint Posture, Process Context (PID+start_time),           |
|     Bounded Graph (100/200), Cases & Cross-Scan Timeline          |
| v3: Ed25519 Packs, Offline CVE Matching, SBOM, Compliance Mapping |
+-------------------------------------------------------------------+
```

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
Measured on Windows (`benchmark/results/latest_benchmark.json`):
- **Overall median scan time (showcase + 20-file clean set):** `9.7 ms`
- **Clean-set (20 files) median scan time:** `9.57 ms`
- **Clean-set false positives:** `0 / 20`
- **Main process RSS memory:** `56.28 MB`

| Showcase Case | Lens | Expected Verdict | Actual Verdict | Time (ms) |
| --- | --- | --- | --- | --- |
| `verified_source` (`explorer.exe`) | `download` | `verified_source` | `verified_source` | `855.02` |
| `no_known_threats_pdf` | `document` | `no_known_threats` | `no_known_threats` | `550.96` |
| `no_known_threats_txt` | `download` | `no_known_threats` | `no_known_threats` | `18.03` |
| `unverified_double_ext` (`.pdf.exe`) | `download` | `unverified` | `unverified` | `114.69` |
| `cannot_inspect_packed` | `download` | `cannot_inspect` | `cannot_inspect` | `44.21` |
| `cannot_inspect_zip_bomb` | `download` | `cannot_inspect` | `cannot_inspect` | `11.58` |
| `cannot_inspect_encrypted_pdf` | `document` | `cannot_inspect` | `cannot_inspect` | `410.58` |

---

## Running Tests
```powershell
.\.venv\Scripts\pytest.exe -q
```
Project SBOM is included at [trustlens.cdx.json](trustlens.cdx.json).
