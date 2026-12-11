# System Overview

## High-Level Architecture

TrustLens is structured as a modular, offline-first workstation organized around shared versioned schemas (`trustlens/core/schemas/`) and strict isolation between untrusted byte parsing and host orchestration.

```text
+-------------------------------------------------------------------+
| Local UI (Vanilla HTML/CSS/JS, Zero CDNs)                         |
| Simple View (default) <---> Technical View                        |
+---------------------------------+---------------------------------+
                                  | 127.0.0.1 + Session Token + Origin/Host Check
+---------------------------------v---------------------------------+
| FastAPI Local Server (trustlens/api/)                             |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
| Core Orchestration (trustlens/core/orchestration/)                |
| - 5-Step Verdict Precedence & Dual Scoring                        |
| - Gates (G1-G6), Stories, Deterministic YAML Explanations         |
+------+--------------------------+--------------------------+------+
       |                          |                          |
+------v--------+        +--------v--------+        +--------v--------+
| Warm Worker   |        | Platform        |        | Storage &       |
| Pool (2-4)    |        | Adapters        |        | Reporting       |
| Windows Job   |        | (Win32 / Stubs) |        | SQLite WAL +    |
| Object + Pipe |        |                 |        | HTML/JSON Export|
+------+--------+        +-----------------+        +-----------------+
       |
+------v------------------------------------------------------------+
| Engines (Vertical Slices)                                         |
| v1: inspection (download, document, folder, network)              |
| v2: endpoint_posture, process_context, relationship_graph, cases  |
| v3: vulnerability, sbom, compliance (+ signed offline packs)      |
+-------------------------------------------------------------------+
```

## Release Progression
1. **v1.0 (Milestones 0–4):** Schemas, orchestration, isolated worker pool, SQLite storage, Download/Document/Folder/Network lenses, hardened API, Two-View UI.
2. **v2.0 (Milestones 5–6):** Endpoint posture collectors, PID+start-time process context, bounded relationship graph, cross-scan timeline diffs, Case dossiers.
3. **v3.0 (Milestones 7–9):** Ed25519-signed intelligence packs, offline CVE matching, SPDX/CycloneDX SBOM, CIS/NIST/ISO 27001 evidence mapping, fuzzing, benchmarks, offline wheelhouse.
