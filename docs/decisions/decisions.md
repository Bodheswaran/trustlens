# Architecture & Design Decisions

## ADR-001: Four Mutually Exclusive Verdicts + Separate Severity
- **Decision:** Use exactly four verdicts (`cannot_inspect`, `verified_source`, `no_known_threats`, `unverified`) evaluated in strict 5-step precedence, paired with a separate `severity` (`info | low | medium | high | critical`) and dual scores (`modified_score`, `malicious_score`).
- **Rationale:** Separates epistemic inspectability and provenance from threat urgency, prevents overclaiming `"safe"` or `"clean"`, and distinguishes cracked/tampered software from overtly malicious behavior.

## ADR-002: Versioned v3-Ready Pydantic v2 Data Contracts from Milestone 0
- **Decision:** Define `Asset`, `Observation`, `Finding`, `GateResult`, `Story`, `Relationship`, `CoverageInfo`, `Assessment`, and `Case` in `trustlens/core/schemas/` with explicit `schema_version` fields.
- **Rationale:** Allows `v1.0` (Artifact Inspection), `v2.0` (Endpoint Posture, Process Context, Bounded Graph, Cases), and `v3.0` (Signed Packs, CVE Matching, SBOM, Compliance) to plug into the same storage, orchestration, API, and export pipeline without breaking schema migrations.
- **Epistemic Rule:** `Observation` records raw factual telemetry separately from derived `Finding` records, and `Relationship` mandates an explicit `epistemic_label` (`observed | derived | hypothesized`).

## ADR-003: Windows-First Platform Adapter with Honest Portability
- **Decision:** Place OS-specific inspection behind `trustlens/platform/base.py` (`windows.py` for Windows 10/11, `linux.py` returning explicit `"not available on this platform"` status).
- **Rationale:** Avoids silently skipping platform-dependent checks and preserves honest `not_checked` reporting.

## ADR-004: Warm Worker Pool with Windows Job Object Controls
- **Decision:** Isolate all untrusted file parsing in a warm pool of 2–4 persistent Python subprocesses communicating via bounded newline-delimited JSON over stdio, governed by Windows Job Objects, timeouts, and respawn-on-fault.
- **Rationale:** Prevents parser crashes or malicious inputs from compromising the API process while avoiding per-file Python interpreter startup overhead during folder scans.

## ADR-005: Deterministic Rules & Offline-Only Stack
- **Decision:** Zero runtime LLM/ML dependencies, zero external CDNs, vanilla HTML/CSS/JS UI, SQLite in WAL mode, and deterministic Python/YARA/YAML rulesets.
- **Rationale:** Guarantees reproducible verdicts, offline air-gapped operation, and auditability of every finding back to a `rule_id` and evidence offset.

## ADR-006: Prebuilt YARA-X Engine (`yara-x`) for Python 3.11–3.14 Compatibility
- **Decision:** Use VirusTotal's `yara-x` (`cp39-abi3` prebuilt wheel) behind an internal YARA adapter rather than requiring local MSVC compilation of `yara-python`.
- **Rationale:** Enables reproducible offline wheelhouse packaging across Python 3.11–3.14 on Windows without requiring Visual Studio C++ Build Tools, while still supporting pre-compiled serialized YARA rule loading at worker startup.
