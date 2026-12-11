# Threat Model & Isolation Boundaries

## 1. Trust Boundaries
1. **Untrusted Artifact Boundary:** Every scanned file, archive, document, or SBOM is treated as hostile bytes. Untrusted bytes are **never** parsed, imported, executed, `eval`'d, or unpickled inside the FastAPI main process.
2. **Parser Worker Subprocess Boundary (`trustlens/workers/`):** Untrusted parsing occurs inside persistent worker subprocesses managed by a warm pool (2–4 workers) over newline-delimited JSON stdio pipes.
3. **Localhost API Boundary (`127.0.0.1`):** The HTTP server binds strictly to loopback (`127.0.0.1`), enforces a random per-session bearer/header token, and strictly validates `Host` and `Origin` headers to defend against CSRF and DNS-rebinding attacks.
4. **Offline Intelligence Pack Boundary (`trustlens/updates/`):** Packs are verified with Ed25519 signatures, SHA-256 content hashes, schema compatibility, and monotonic version checks before staging. Trusted public keys live outside imported packs—a pack can never add or replace its own trust anchor.

## 2. Windows Worker Isolation Controls & Honest Limitations
- **Windows Job Object:** Each worker subprocess is assigned to a Windows Job Object configured with:
  - Hard process/job memory cap
  - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (prevents orphaned parsers)
  - UI restrictions (blocks clipboard, desktop switching, global atoms, and display settings changes)
- **Restricted / Low-Integrity Token:** Workers attempt to launch with a restricted / low-integrity security token; when running non-elevated and token creation is constrained by OS policy, the fallback is explicitly logged in audit metadata.
- **Explicit Limitation:** **Windows Job Objects are resource and lifecycle controls, not a full OS security sandbox.** They prevent runaway CPU/memory exhaustion, UI abuse, and lingering child processes, and must always be paired with strict parser bounds (200 MB deep-parse cap, archive depth cap 3, zip-bomb ratio/size caps, 30s timeout, and immediate kill-and-respawn on breach).

## 3. Read-Only & Zero-Execution Guarantees
- Source files are opened read-only; SHA-256 hashes before and after inspection must remain identical.
- Symlinks and NTFS reparse loops are detected and rejected during folder/archive traversal.
- Path traversal (`..`, rooted paths inside archives) is rejected prior to extraction/inspection.
- Logs and SQLite records never store secret tokens, raw PII, or arbitrary file payloads.
