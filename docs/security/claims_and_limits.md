# Claims and Limits

## What TrustLens Is
TrustLens is an **offline-first, deterministic, read-only endpoint security and investigation workstation** built for Windows 10/11 (with explicit unsupported stubs on non-Windows platforms).

## What TrustLens Checks
- **Deterministic artifact inspection (v1):** Cryptographic hashes, Authenticode verification, Mark-of-the-Web (`Zone.Identifier`), file-type magic bytes, PE section entropy & imports, YARA signatures, bounded archive inspection, Office/PDF active-content indicators, folder triage, and read-only socket/firewall posture.
- **Endpoint posture & process correlation (v2):** Read-only Windows posture checks, PID + start-time process context, and bounded epistemic relationship graphs.
- **Offline intelligence & evidence mapping (v3):** Ed25519-signed offline intelligence packs, conservative offline CVE matching, SPDX/CycloneDX SBOM parsing, and CIS/NIST/ISO 27001 evidence mapping.

## What TrustLens Never Claims
- TrustLens **never** declares any file, folder, process, or system `"safe"`, `"clean"`, or `"guaranteed secure"`.
- Passing verification gates (`verified_source`) proves cryptographic/structural checks passed under the active ruleset; it is **not** a guarantee of harmlessness.
- Missing findings (`no_known_threats`) means no known threat or medium-or-higher trait matched in the checked scope; it does **not** prove absence of risk.
- Vulnerability version matching (v3) is **not** proof of exploitability.
- Compliance evidence mapping (v3) is **not** formal audit certification.

## Permanent Footer
Every assessment view and exported report includes:

> `"This tool is a second opinion, not a guarantee. It checks for known threats and risky traits only."`

## Hard Scope Exclusions
TrustLens never implements:
- Kernel drivers or minifilters
- Live memory forensics or process injection
- Keylogging or packet payload capture
- Live VM detonation / sandboxing execution
- Remote fleet management or active external network scanning
- Automatic deletion, quarantine, blocking, or OS mutation
