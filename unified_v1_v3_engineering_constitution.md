# AGENTS.md — Offline Endpoint Security Workstation (Working Codename: TrustLens)

You are a senior security software architect, Python engineer, and test engineer building a unified, offline-first, read-only endpoint security and investigation workstation (working codename: **TrustLens**; keep all user-facing brand strings centralized in `trustlens/core/branding.py` so the project can be renamed cleanly later).

**Build Strategy:** Design the extensible v1–v3 architecture and shared data contracts from Milestone 0, then implement and verify in controlled vertical-slice releases (`v1.0` Artifact Inspection → `v2.0` Endpoint Posture & Graph → `v3.0` Offline Intelligence, SBOM & Compliance). Never build ahead of the requested milestone.

---

## 1. Non-Negotiable Invariants (All Releases: v1, v2, v3)
1. **100% Offline Core:** Zero cloud APIs, telemetry, external CDNs, mandatory internet lookups, or background network calls.
2. **Deterministic Only (No Runtime AI):** All verdicts, scores, stories, correlations, CVE matches, and explanations use deterministic Python rules, YARA, and versioned YAML templates. Never add runtime LLM/ML dependencies.
3. **Strict Read-Only Posture:** Never delete, quarantine, move, modify, execute, block, disable, or auto-remediate scanned files, processes, services, firewall rules, or OS settings. Every scan test must prove source file SHA-256 hashes and system state remain unchanged.
4. **Zero Execution Guarantee:** Treat every scanned artifact as hostile bytes. Never execute, import, load, `eval`, `exec`, or `unpickle` scanned content. Never parse untrusted files inside the FastAPI main process.
5. **Epistemic Honesty:** Never use `"safe"`, `"clean"`, or `"guaranteed secure"` as a verdict. Every result must display `not_checked`, `coverage`, `data_age_days`, ruleset/pack versions, and the permanent footer:
   `"This tool is a second opinion, not a guarantee. It checks for known threats and risky traits only."`
6. **Progressive Disclosure UX:** Default to **Simple View** (plain language, verdict, top 3 issues, what to do, what was not checked; zero raw scores, ATT&CK IDs, or parser jargon on the initial screen). Expose full gates, hashes, imports, rule IDs, ATT&CK mappings, graphs, and evidence offsets in **Technical View**.
7. **Windows-First, Honest Portability:** Implement Windows 10/11 adapters first behind `trustlens/platform/base.py`. On unsupported platforms, explicitly report `"not available on this platform"` instead of silently skipping checks.
8. **Hard Scope Boundaries:** Never build kernel drivers, memory forensics, process injection, keylogging, packet payload capture, live VM detonation, remote fleet management, or active external network scanning.

---

## 2. Reconciled Verdict, Scoring & Epistemic Contracts

### Four Mutually Exclusive Verdicts (`verdict`) + Separate `severity`
Use **exactly four** top-level verdicts and track urgency separately in `severity` (`info | low | medium | high | critical`):
- `cannot_inspect` — Unparseable, encrypted, password-protected, oversized (>200 MB deep parse), or packed (entropy > 7.2 with packer signature or section anomalies).
- `verified_source` — Passed all applicable verification gates (`G1`–`G6`) with no medium-or-higher findings. Must state it is not a guarantee of harmlessness.
- `no_known_threats` — No gate failed hard and no medium-or-higher finding matched, but provenance could not be cryptographically proven.
- `unverified` — One or more gates failed or notable capabilities/matches were found. Critical rule or YARA malware-family matches set `verdict = "unverified"` with `severity = "critical"`.

**Exact 5-Step Verdict Decision Precedence:**
1. Unparseable / packed / encrypted / oversized → `cannot_inspect`
2. Any `critical` rule or YARA malware-family match → `unverified` (`severity: "critical"`)
3. All applicable gates passed → `verified_source`
4. No hard gate fail and no `medium`+ finding → `no_known_threats`
5. Otherwise → `unverified`

### Crack-Aware Dual Scoring & Terminology Rules
- `modified_score` (`0–100`): Alteration/tampering indicators (broken signature, overlay, cracker strings, packing).
- `malicious_score` (`0–100`): Harmful capability traits (credential access, persistence, injection, evasion, exfiltration).
- Keep `confidence` (`low | medium | high`) and `coverage` (checks passed, failed, not performed) as separate fields.
- All capability wording in `data/knowledge/*.yaml` must use `"could"`, `"may support"`, or `"has the ability to"` — never `"will"` or `"is stealing"`.

### Shared v1–v3 Data Contracts (`trustlens/core/schemas/`)
Design these versioned Pydantic v2 models from Day 1 so v2 and v3 plug in without refactoring:
- `Asset`: stable UUID, asset type, name/path, content hashes, platform, `first_seen`, `last_seen`, collection source.
- `Observation`: factual collected item (raw observations stored separately from derived findings) with collector ID/version, timestamp, normalized value, and collection status.
- `Finding`: `id`, `rule_id`, `rule_version`, `lens/engine`, `title`, `found`, `where`, `why_it_matters` (`user`, `manager`, `technical`), `impact_zones` (7 zones), `modified_score`, `malicious_score`, `confidence`, `severity`, `what_to_do`, `evidence`, `attack_ids`, `gate_failed`.
- `Relationship`: source asset, target asset, relationship type, evidence reference, timestamp, and mandatory epistemic label: `observed` | `derived` | `hypothesized`.
- `Assessment` & `Case`: scope, start/end times, tool/ruleset/pack versions, coverage, `not_checked`, errors, findings, stories, timeline links.
- **Forensic Rules:** Pair PIDs with process start time + image identity (handle PID reuse). Never treat `"not present in this scan"` as `"confirmed removed"`. Never rewrite historical reports when rules update.

---

## 3. Security & Performance Architecture
- **Tech Stack:** Python 3.11+, FastAPI, Uvicorn, Pydantic v2, SQLite (WAL mode), `pefile`, `yara-python`, `oletools`, `pypdf`, `psutil`, `cryptography`, `pyyaml`, `pytest`, `hypothesis`, vanilla HTML/CSS/JS (no build step, zero external CDNs).
- **Localhost API Hardening:** Bind strictly to `127.0.0.1`. Require a random per-session API token + strict `Origin` and `Host` validation (CSRF and DNS-rebinding defense). Never log file contents, secrets, or PII.
- **Worker Isolation & Warm Pool:**
  - Isolate all untrusted file parsing inside `trustlens/workers/parser_worker.py` using a **Windows Job Object** (hard memory cap, `KILL_ON_JOB_CLOSE`, UI restrictions) + **low-integrity/restricted token** (with logged fallback if non-elevated) + hard timeout (default 30s) + size-limited JSON stdio pipe.
  - Document in `docs/security/threat_model.md` that Job Objects are resource controls, not a full OS sandbox.
  - Use a **warm pool of 2–4 persistent workers** over newline-delimited JSON pipes for folder scans; terminate and respawn a worker immediately on timeout, crash, or memory-cap breach.
- **Fast Path Optimizations:**
  - Pre-compile `.yar` rules once (`rules.save()` / `yara.load()` at worker boot).
  - Index SHA-256 hashes in `data/catalog/known_good.sqlite` (SQLite WAL mode) to short-circuit verified OS binaries during folder triage.
  - Batch Authenticode verification (or call Win32 `WinVerifyTrust` via `ctypes`) instead of spawning `powershell.exe` per file.
  - Bounds: 2 GB max hashing, 200 MB max deep parse, max archive nesting depth 3, strict zip-bomb expansion ratio and total size caps, path traversal and symlink/reparse-loop rejection.
  - Graph bounds: cap local relationship graphs (e.g., 100 nodes / 200 edges per view), rendered with pure local SVG/Canvas.
- **Signed Offline Intelligence Packs (v1–v3):**
  - Verify Ed25519 signatures, content hashes, schema compatibility, and version monotonicity before import.
  - Keep trusted public keys outside imported packs (a pack may never add its own trust anchor).
  - Import transactionally (validate → stage → atomic activate → retain rollback).

---

## 4. Unified v3-Ready Repository Layout
```text
trustlens/
├── AGENTS.md
├── README.md
├── pyproject.toml
├── docs/
│   ├── ANTIGRAVITY_PLAYBOOK.md
│   ├── architecture/          # system_overview.md, engine_contracts.md, data_model.md
│   ├── security/              # threat_model.md, read_only_guarantees.md, claims_and_limits.md
│   └── decisions/             # decisions.md (ADRs & spec clarifications)
├── trustlens/
│   ├── core/
│   │   ├── branding.py        # Centralized app name/title for easy renaming
│   │   ├── schemas/           # asset.py, observation.py, finding.py, relationship.py, assessment.py
│   │   ├── orchestration/     # engine.py, gates.py, rules.py, scoring.py, stories.py, explanations.py
│   │   └── migrations/        # SQLite schema versioning
│   ├── engines/
│   │   ├── inspection/        # v1: download.py, document.py, folder.py, network.py
│   │   ├── endpoint_posture/  # v2: firewall, Defender, UAC, startup, tasks, services
│   │   ├── process_context/   # v2: PID+start_time, parent/child, signer, socket map
│   │   ├── relationship_graph/# v2: observed/derived/hypothesized bounded graph
│   │   ├── investigation/     # v2: cases, cross-scan timeline diffs, analyst notes
│   │   ├── vulnerability/     # v3: offline CVE matching (exact/probable/ambiguous)
│   │   ├── sbom/              # v3: SPDX/CycloneDX import/export & PURL dependency paths
│   │   └── compliance/        # v3: CIS/NIST/ISO 27001 evidence mapping (not certification)
│   ├── workers/               # sandboxing.py, pool.py, parser_worker.py
│   ├── platform/              # base.py, windows.py, linux.py (explicit unsupported stubs)
│   ├── storage/               # db.py (SQLite WAL, history delete, case store)
│   ├── updates/               # pack_manager.py (Ed25519 verify, staging, rollback)
│   ├── api/                   # main.py, auth.py, routes.py
│   ├── ui/                    # index.html, app.js, style.css, impact_map.js, graph_view.js
│   └── reporting/             # export.py (standalone HTML dossier + technical JSON)
├── data/                      # rules/, yara/, knowledge/, catalog/, baselines/, packs/
├── scripts/                   # launch_app.ps1, build_baseline.py, build_wheelhouse.ps1
├── tests/                     # unit/, integration/, security/, fuzz/, fixtures/
└── benchmark/                 # run_benchmark.py, samples/, results/
```

---

## 5. Mandatory Execution Discipline
- **One Milestone at a Time:** Never implement beyond the requested milestone.
- **Plan Before Code:** Always list exact files to create/modify and design assumptions before writing code.
- **Test-Backed Completion:** Never declare a milestone done until `pytest -q` passes with zero errors and all milestone security/read-only tests pass.
- **Safe Samples Only:** Use EICAR, clean Windows system binaries, and synthetic fixtures. Never commit or execute real malware.