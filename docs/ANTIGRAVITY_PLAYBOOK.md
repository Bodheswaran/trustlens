# Google Antigravity — Master Build Playbook (Unified v1 → v2 → v3)

Follow this exact operational loop for every milestone so Antigravity stays fast, clean, and bug-free:
1. **Paste the Milestone Prompt** (always starting with `/plan`).
2. **Review & Approve** the proposed file list and assumptions.
3. **Verify Green Tests** (`pytest -q` + milestone security checks).
4. **Commit to Git:** `git add -A && git commit -m "Milestone X: ..."`
5. **Run `/compact`** in Antigravity before starting the next milestone to clear stale context.

---

## Pre-Flight Checklist (Before Opening Antigravity)
1. Create a folder (e.g., `trustlens/`) and run `git init`.
2. Place `AGENTS.md` in the root folder and this file in `docs/ANTIGRAVITY_PLAYBOOK.md`.
3. Create a Python 3.11+ virtual environment (`python -m venv .venv`) and activate it.
4. Open the folder in Google Antigravity.

---

## RELEASE 1.0 — Core Artifact Inspection (Vertical Slice First)

### Milestone 0: Unified v3-Ready Foundation & Schemas
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 0 (Foundations & Shared v1-v3 Contracts):
1. Create the repository directory skeleton from @AGENTS.md and pyproject.toml with pinned Python 3.11+ dependencies.
2. Create trustlens/core/branding.py (centralized app name/title so we can rename later) and docs:
   - docs/security/claims_and_limits.md
   - docs/security/threat_model.md (noting Windows Job Objects are resource controls, not a full OS sandbox)
   - docs/decisions/decisions.md (recording the reconciled 4-verdict + separate severity model and v3-ready schema contracts)
   - docs/architecture/system_overview.md
3. Implement versioned Pydantic v2 schemas in trustlens/core/schemas/ for Asset, Observation, Finding, GateResult, Story, Relationship (with observed|derived|hypothesized labels), CoverageInfo, Assessment, and Case.
4. Write unit tests validating valid/invalid fixtures and proving forbidden verdict strings ("safe", "clean", "guaranteed secure") are rejected by schema validation.
Run `pytest -q` and report files created, test results, and any design assumptions.
```

### Milestone 1: Core Engine, Warm Isolated Worker & Vertical Slice
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 1 (Core Engine + Isolated Worker Pool + End-to-End Vertical Slice):
1. Implement trustlens/core/orchestration/ (rules.py, knowledge.py, scoring.py, gates.py, engine.py) enforcing the exact 5-step verdict decision order and dual scoring (modified_score vs malicious_score).
2. Implement trustlens/workers/ (sandboxing.py, parser_worker.py, pool.py) using a warm pool of 2-4 Windows Job Object subprocesses with hard timeout (default 30s), memory cap, size-limited JSON stdio pipe, and restricted/low-integrity token fallback.
3. Implement trustlens/storage/db.py (SQLite WAL mode, schema migration table, scan history + delete history) and trustlens/reporting/export.py (minimal standalone HTML + JSON vertical-slice export).
4. Write unit and security tests proving:
   - A deliberately hung parser is terminated cleanly at timeout and the pool respawns a healthy worker.
   - A mock rule runs end-to-end: safe input -> worker parse -> Finding -> verdict -> explanation -> JSON/HTML export.
   - Source file SHA-256 is identical before and after scanning.
   - Unit test coverage on trustlens/core/ is >= 80%.
Run `pytest -q --cov=trustlens/core` and report results.
```

### Milestone 2: Download Lens (DL-001–DL-011) & Verification Gates (G1–G6)
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 2 (Download Lens & Gates G1–G6):
1. Implement trustlens/platform/base.py, windows.py (batched Authenticode / WinVerifyTrust check, Mark-of-the-Web Zone.Identifier reader), and linux.py (explicit "not available on this platform" stubs).
2. Implement trustlens/engines/inspection/download.py inside the worker boundary:
   - DL-001 to DL-011: SHA-256/MD5 catalog lookup, Authenticode chain, magic-byte vs extension & double-extension checks, section entropy & packer YARA rules, overlays, Win32 import capability classes, embedded strings, pre-compiled YARA loading, bounded archive inspection (max depth 3, zip-bomb ratio/size caps, path traversal rejection), crack indicators, MotW domain.
   - Gates G1–G6 (Identity, Integrity, Provenance, Structure, Capability Fit, Policy) and capability combination rules (data/rules/combos.yaml) with software purpose profiles (game, utility, document, remote_admin, security_tool).
3. Populate initial data/rules/, data/yara/, and data/knowledge/ YAML files using only non-alarmist wording ("could", "may support").
4. Write tests with EICAR, a signed Windows binary, a modified copy of that binary (fails G2), a high-entropy/packed synthetic binary (cannot_inspect), a double-extension file, and a synthetic zip bomb (blocked safely).
Run `pytest -q` and report outcomes.
```

### Milestone 3: Document Lens (DOC-001–DOC-008) & Folder Lens (FOL-001–FOL-007)
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 3 (Document Lens & Folder Lens):
1. Implement trustlens/engines/inspection/document.py (DOC-001 to DOC-008: oletools VBA/XLM auto-exec macros & suspicious APIs, remote templates, embedded OLE, DDE/formula checks, pypdf + custom PDF keyword scanner for /JavaScript, /JS, /OpenAction, /Launch, /EmbeddedFile, /URI, encrypted/malformed -> cannot_inspect).
2. Implement trustlens/engines/inspection/folder.py (FOL-001 to FOL-007) using the warm worker pool and SQLite known_good.sqlite SHA-256 short-circuit (bounded depth/file caps, symlink/reparse loop prevention, disguised executables, hidden/system binaries, scripts in user folders, top-3 review summary).
3. Add scripts/build_baseline.py to populate data/catalog/known_good.sqlite from clean local OS binaries.
4. Write tests covering benign macro fixtures, clean/encrypted PDFs, traversal/symlink loops, and a 1,000-file mixed folder quick-scan timing test.
Run `pytest -q` and report folder scan duration and memory usage.
```

### Milestone 4: Network Lens (NET-001–NET-006), Hardened Local API & Two-View UI
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 4 (Network Lens, Hardened Local API, Two-View UI & Stories):
1. Implement trustlens/engines/inspection/network.py (read-only NET-001 to NET-006 via psutil + Windows firewall profile state; never send packets).
2. Implement trustlens/core/orchestration/stories.py (MITRE ATT&CK story chaining, max 3 per scan) and explanations.py (deterministic YAML-backed investigation trace cards: "Why did this score increase?", "Which gate failed?", "What was not checked?").
3. Implement trustlens/api/ (main.py, auth.py, routes.py) bound strictly to 127.0.0.1 with random per-session token, strict Origin/Host validation (CSRF & DNS-rebinding defense), and scan/history/report/settings endpoints.
4. Build trustlens/ui/ (index.html, app.js, style.css, impact_map.js) in vanilla HTML/CSS/JS with zero external CDNs:
   - Simple View default (verdict banner, 7-zone impact map, top 3 issues, plain-language next steps, not_checked list, permanent disclaimer, data-age banner).
   - Technical View toggle (gates, dual scores, imports, rule IDs, ATT&CK IDs, evidence offsets, trace cards).
   - History page (with clear/delete) and Settings page (purpose profile, policy import, update status).
5. Add scripts/launch_app.ps1 to start Uvicorn on a free localhost port and open Microsoft Edge in frameless `--app` mode with the session token.
6. Add API security tests (missing token, bad Origin/Host) and listener tests (127.0.0.1 vs 0.0.0.0).
Run `pytest -q` and confirm all UI assets load cleanly offline.
```

---

## RELEASE 2.0 — Endpoint Security Workstation (Posture, Process Context & Graph)

### Milestone 5: Endpoint Posture & Process/Service Context Engines
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 5 (v2 Endpoint Posture & Process/Service Context):
1. Implement trustlens/engines/endpoint_posture/ (read-only Windows collectors for firewall profiles, Defender/security product status, UAC config, startup folders, Run/RunOnce keys, scheduled tasks, and service metadata; return partial results with explicit collection errors if a Windows API is restricted).
2. Implement trustlens/engines/process_context/ (enumerate processes/services via documented OS interfaces; correlate PID + start_time + image path + signer + SHA-256 + parent PID + listening socket ownership; handle PID reuse explicitly).
3. Store raw Observations separately from derived Findings in SQLite.
4. Add Posture and Processes/Services views to trustlens/ui/ (Simple + Technical views) and write read-only verification tests proving no system settings, services, or files are mutated.
Run `pytest -q` and report results.
```

### Milestone 6: Bounded Relationship Graph, Cross-Scan Timeline & Case Workspace
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 6 (v2 Relationship Graph, Timeline Diffs & Case Dossier):
1. Implement trustlens/engines/relationship_graph/ connecting Files, Hashes, Publishers, Processes, Services, Startup Entries, Sockets, Domains/URLs, Rules, and Findings. Every edge must carry provenance and an explicit epistemic label (`observed` | `derived` | `hypothesized`). Enforce strict node/edge caps (100 nodes / 200 edges per view).
2. Implement trustlens/engines/investigation/ for multi-assessment Cases, analyst notes, and cross-scan timeline diffs. Explicitly distinguish "not present in this scan" from "confirmed removed" when collection is partial.
3. Add trustlens/ui/graph_view.js (pure local SVG/Canvas, zero external CDNs) and Case/Timeline views, and upgrade trustlens/reporting/export.py to export complete self-contained single-file HTML and JSON case dossiers.
4. Write tests proving inferred/hypothesized edges never appear as observed, incomplete scans never report "confirmed removed", and exported HTML has zero external http/https asset links.
Run `pytest -q` and report results.
```

---

## RELEASE 3.0 — Offline Security Intelligence, SBOM & Compliance Mapping

### Milestone 7: Signed Intelligence Pack Manager & Offline CVE Matching
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 7 (v3 Pack Manager & Offline Vulnerability Matching):
1. Implement trustlens/updates/pack_manager.py with Ed25519 signature verification, content hash checks, schema compatibility, version monotonicity/rollback protection, and transactional activation (validate -> stage -> atomic activate -> retain rollback). Trusted public keys must live outside imported packs.
2. Implement trustlens/engines/vulnerability/ to normalize local software/component identities and match against signed offline CVE test packs. Record exact pack version and source record, and classify match quality (`exact` | `probable` | `ambiguous` | `insufficient_data`). Never claim exploitability from version match alone.
3. Write tests proving tampered, expired, or downgraded packs are rejected, rollback works, and exact/probable/ambiguous CVE matches are labeled honestly.
Run `pytest -q` and report results.
```

### Milestone 8: SBOM Analysis & Compliance Evidence Mapping
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 8 (v3 SBOM Supply-Chain & Compliance Evidence Mapping):
1. Implement trustlens/engines/sbom/ supporting SPDX and CycloneDX JSON import/export, PURL/license/hash extraction, dependency path tracing to flagged components, and strict size/nesting bounds. Never install, download, or execute packages.
2. Implement trustlens/engines/compliance/ mapping v1/v2/v3 observations and findings to versioned CIS, NIST CSF, and ISO 27001 control packs using only five honest statuses: `Supported`, `Gap observed`, `Not assessed`, `Not applicable`, `Needs review`. Clearly state this is evidence mapping, never certification.
3. Integrate SBOM and Compliance tabs into the UI and Case Dossier export.
4. Write tests for malformed/oversized SBOM rejection, dependency path tracing, and compliance status accuracy.
Run `pytest -q` and report results.
```

### Milestone 9: Fuzzing, Benchmarks, Offline Wheelhouse & Release Polish
```text
/plan Read @AGENTS.md.
Build ONLY Milestone 9 (Hardening, Fuzzing, Benchmarks & Offline Packaging):
1. Add hypothesis fuzz tests in tests/fuzz/ targeting PE, OLE/OOXML, PDF, archive, and SBOM parsers inside the isolated worker boundary.
2. Implement benchmark/run_benchmark.py with a safe "Four-Verdict Showcase" sample pack (verified_source, no_known_threats, unverified, cannot_inspect) + clean-file set runner outputting actual median scan time, memory usage, and false-positive counts to benchmark/results/.
3. Add scripts/build_wheelhouse.ps1 for offline .whl packaging, generate a project SBOM, and finalize README.md with architecture diagram, offline install instructions, claims/limits, known limitations, and real recorded benchmark numbers.
Run the full test suite (`pytest -q`) and benchmark script, and report exact observed numbers.
```

---

## Checkpoint Audit Prompts (Run After Milestones 2, 4, 6 & 9)
- **Security Audit:** `Review the current codebase against @docs/security/threat_model.md and @AGENTS.md. Check parser isolation, main-process file reads, archive/SBOM bounds, path traversal, localhost token/Origin/Host validation, and read-only guarantees. List concrete gaps by file and line. Do not edit code yet.`
- **UX & Honesty Audit:** `Audit Simple View and @data/knowledge/ as a non-technical user. Flag any jargon, raw scores, ATT&CK IDs, fear language, or forbidden verdict words ("safe", "clean", "will") on the default screen, and confirm every finding traces to a rule ID and evidence.`
- **Release Gate:** `Perform a release-readiness check covering offline wheelhouse install, read-only hash preservation, hung-worker termination, tampered pack rejection, zero external requests/CDNs, SBOM completeness, and README claims vs. limitations.`