"""Self-contained zero-CDN HTML and JSON report exporters."""

from __future__ import annotations

import html
import json
from typing import Any

from trustlens.core.branding import APP_NAME, APP_TITLE, PERMANENT_DISCLAIMER
from trustlens.core.schemas import Assessment, Case


def export_assessment_json(assessment: Assessment) -> str:
    """Serialize an Assessment to formatted canonical JSON."""
    payload: dict[str, Any] = assessment.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=False)


def export_assessment_html(assessment: Assessment) -> str:
    """Render a standalone offline-safe HTML report with zero external links/CDNs."""
    esc = html.escape

    findings_rows: list[str] = []
    for f in assessment.findings:
        zones = ", ".join(esc(z.value) for z in f.impact_zones)
        attacks = ", ".join(esc(a) for a in f.attack_ids) if f.attack_ids else "None"
        findings_rows.append(
            f"""
            <article class="card">
              <div class="row">
                <strong>{esc(f.title)}</strong>
                <span class="badge sev-{esc(f.severity.value)}">{esc(f.severity.value.upper())}</span>
              </div>
              <p><strong>Found:</strong> {esc(f.found)}</p>
              <p><strong>Where:</strong> <code>{esc(f.where)}</code></p>
              <p><strong>What to do:</strong> {esc(f.what_to_do)}</p>
              <details>
                <summary>Technical details (Rule {esc(f.rule_id)})</summary>
                <p><strong>Rule:</strong> {esc(f.rule_id)} v{esc(f.rule_version)} | <strong>Lens:</strong> {esc(f.lens)}</p>
                <p><strong>Dual scores:</strong> Modified {f.modified_score}/100 | Malicious {f.malicious_score}/100</p>
                <p><strong>Impact zones:</strong> {zones}</p>
                <p><strong>ATT&amp;CK IDs:</strong> {attacks}</p>
                <p><strong>Technical note:</strong> {esc(f.why_it_matters.technical)}</p>
              </details>
            </article>
            """
        )

    findings_html = (
        "\n".join(findings_rows)
        if findings_rows
        else "<p>No findings matched the active deterministic ruleset.</p>"
    )

    gate_rows = "\n".join(
        f"<tr><td>{esc(g.gate_id.value)}</td><td>{esc(g.name)}</td>"
        f"<td>{esc(g.status.value)}</td><td>{esc(g.summary)}</td></tr>"
        for g in assessment.gate_results
    )

    not_checked_items = (
        "".join(f"<li>{esc(item)}</li>" for item in assessment.not_checked)
        if assessment.not_checked
        else "<li>None recorded</li>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>{esc(APP_TITLE)} — Inspection Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 2rem auto; max-width: 960px; color: #111827; background: #f8fafc; line-height: 1.5; }}
    header, section, footer {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem; }}
    .verdict-banner {{ border-left: 6px solid #0f172a; padding-left: 1rem; }}
    .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.8rem; font-weight: 600; background: #e2e8f0; }}
    .sev-critical, .sev-high {{ background: #fee2e2; color: #991b1b; }}
    .sev-medium {{ background: #fef3c7; color: #92400e; }}
    .sev-low, .sev-info {{ background: #e0f2fe; color: #075985; }}
    .card {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 1rem; margin-bottom: 0.75rem; }}
    .row {{ display: flex; justify-content: space-between; align-items: center; gap: 1rem; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; border-bottom: 1px solid #e2e8f0; padding: 0.5rem; font-size: 0.9rem; }}
    code {{ background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 3px; word-break: break-all; }}
    footer {{ font-size: 0.9rem; color: #334155; background: #f1f5f9; }}
  </style>
</head>
<body>
  <header>
    <h1>{esc(APP_NAME)} Inspection Report</h1>
    <div class="verdict-banner">
      <p><strong>Verdict:</strong> <code>{esc(assessment.verdict.value)}</code> |
         <strong>Severity:</strong> {esc(assessment.severity.value)} |
         <strong>Confidence:</strong> {esc(assessment.confidence.value)}</p>
      <p><strong>Target:</strong> <code>{esc(assessment.target)}</code></p>
      <p><strong>Scope:</strong> {esc(assessment.scope)} |
         <strong>Ruleset:</strong> {esc(assessment.ruleset_version)} |
         <strong>Data age:</strong> {assessment.data_age_days} day(s)</p>
      <p><strong>Coverage:</strong> {assessment.coverage.performed_checks}/{assessment.coverage.total_checks} checks performed ({round(assessment.coverage.coverage_ratio * 100, 1)}%)</p>
    </div>
  </header>

  <section>
    <h2>Findings</h2>
    {findings_html}
  </section>

  <section>
    <h2>Verification Gates</h2>
    <table>
      <thead><tr><th>Gate</th><th>Name</th><th>Status</th><th>Summary</th></tr></thead>
      <tbody>{gate_rows}</tbody>
    </table>
  </section>

  <section>
    <h2>What Was Not Checked</h2>
    <ul>{not_checked_items}</ul>
  </section>

  <footer>
    <p>{esc(PERMANENT_DISCLAIMER)}</p>
  </footer>
</body>
</html>
"""


def export_compliance_dossier_json(mapped: dict[str, Any]) -> str:
    """Serialize Compliance Evidence Mapping to formatted JSON."""
    payload = {
        **mapped,
        "tool_disclaimer": PERMANENT_DISCLAIMER,
    }
    return json.dumps(payload, indent=2)


def export_compliance_dossier_html(mapped: dict[str, Any]) -> str:
    """Render standalone zero-CDN HTML Compliance Evidence Dossier."""
    esc = html.escape
    rows: list[str] = []
    for fw_name, fw_data in mapped.get("frameworks", {}).items():
        fw_label = fw_data.get("display_name", fw_name)
        fw_ver = fw_data.get("version", "")
        for c in fw_data.get("controls", []):
            rows.append(
                f"<tr><td>{esc(fw_label)} {esc(fw_ver)}</td>"
                f"<td><code>{esc(c['control_id'])}</code></td>"
                f"<td>{esc(c['title'])}</td>"
                f"<td><strong>{esc(c['status'])}</strong></td>"
                f"<td>{esc(c['rationale'])}</td></tr>"
            )
    counts = mapped.get("status_counts", {})
    summary_items = " | ".join(
        f"{esc(k)}: {int(v)}" for k, v in counts.items()
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>{esc(APP_NAME)} Compliance Evidence Dossier</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 2rem auto; max-width: 1024px; color: #111827; background: #f8fafc; line-height: 1.5; }}
    header, section, footer {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; border-bottom: 1px solid #e2e8f0; padding: 0.5rem; font-size: 0.9rem; }}
    code {{ background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 3px; }}
    footer {{ font-size: 0.9rem; color: #334155; background: #f1f5f9; text-align: center; }}
  </style>
</head>
<body>
  <header>
    <h1>{esc(APP_NAME)} Compliance Evidence Mapping</h1>
    <p>{esc(mapped.get('disclaimer', ''))}</p>
    <p><strong>Pack Version:</strong> {esc(str(mapped.get('pack_version', '')))} | <strong>Active CVE Packs:</strong> {int(mapped.get('cve_packs_loaded', 0))}</p>
    <p>{summary_items}</p>
  </header>
  <section>
    <table>
      <thead><tr><th>Framework</th><th>Control</th><th>Title</th><th>Status</th><th>Rationale</th></tr></thead>
      <tbody>{''.join(rows)}</tbody>
    </table>
  </section>
  <footer>
    <p>{esc(PERMANENT_DISCLAIMER)}</p>
  </footer>
</body>
</html>
"""


def export_case_dossier_json(
    case: Case,
    assessments: list[Assessment],
    graph: dict[str, Any],
    timeline: dict[str, Any],
) -> str:
    """Export a complete self-contained JSON Case Dossier."""
    payload = {
        "case": case.model_dump(mode="json"),
        "assessments": [a.model_dump(mode="json") for a in assessments],
        "relationship_graph": graph,
        "timeline": timeline,
        "disclaimer": PERMANENT_DISCLAIMER,
    }
    return json.dumps(payload, indent=2)


def export_case_dossier_html(
    case: Case,
    assessments: list[Assessment],
    graph: dict[str, Any],
    timeline: dict[str, Any],
    *,
    extra_sections_html: str = "",
) -> str:
    """Export a single-file offline HTML Case Dossier with zero external http/https links."""
    esc = html.escape
    notes_html = "".join(
        f"<li><strong>{esc(n.author)}</strong> ({esc(n.created_at.isoformat())}): {esc(n.body)}</li>"
        for n in case.analyst_notes
    ) or "<li>No analyst notes recorded.</li>"

    assessments_html = "".join(
        f"<tr><td><code>{esc(str(a.id))}</code></td><td>{esc(a.scope)}</td>"
        f"<td><code>{esc(a.target)}</code></td><td>{esc(a.verdict.value)}</td>"
        f"<td>{esc(a.severity.value)}</td><td>{len(a.findings)}</td></tr>"
        for a in assessments
    ) or "<tr><td colspan='6'>No assessments attached.</td></tr>"

    edge_rows = "".join(
        f"<tr><td><code>{esc(e['source'])}</code></td><td>{esc(e['relationship_type'])}</td>"
        f"<td><code>{esc(e['target'])}</code></td><td><strong>{esc(e['epistemic_label'])}</strong></td>"
        f"<td>{esc(e['provenance'])}</td></tr>"
        for e in graph.get("edges", [])
    ) or "<tr><td colspan='5'>No relationship edges recorded.</td></tr>"

    diff_rows = []
    for d in timeline.get("diffs", []):
        diff_rows.append(
            f"<div class='card'><strong>{esc(d['verdict_transition'])}</strong> "
            f"(Collection complete: {esc(str(d['collection_complete']))}) — "
            f"New: {len(d['new_findings'])}, Persisting: {len(d['persisting_findings'])}, "
            f"Absent from current scan: {len(d['absent_from_current_scan'])}</div>"
        )
    timeline_html = "".join(diff_rows) or "<p>Need at least 2 assessments for timeline comparison.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>{esc(APP_NAME)} Case Dossier — {esc(case.title)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 2rem auto; max-width: 1024px; color: #111827; background: #f8fafc; line-height: 1.5; }}
    header, section, footer {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem; }}
    .card {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 0.75rem; margin-bottom: 0.5rem; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; border-bottom: 1px solid #e2e8f0; padding: 0.45rem; font-size: 0.88rem; }}
    code {{ background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 3px; word-break: break-all; }}
    footer {{ font-size: 0.9rem; color: #334155; background: #f1f5f9; text-align: center; }}
  </style>
</head>
<body>
  <header>
    <h1>{esc(APP_NAME)} Case Dossier: {esc(case.title)}</h1>
    <p>{esc(case.description)}</p>
    <p><strong>Case ID:</strong> <code>{esc(str(case.id))}</code> | <strong>Assessments:</strong> {len(assessments)}</p>
  </header>

  <section>
    <h2>Included Assessments</h2>
    <table>
      <thead><tr><th>ID</th><th>Scope</th><th>Target</th><th>Verdict</th><th>Severity</th><th>Findings</th></tr></thead>
      <tbody>{assessments_html}</tbody>
    </table>
  </section>

  <section>
    <h2>Cross-Scan Timeline</h2>
    {timeline_html}
  </section>

  <section>
    <h2>Bounded Relationship Graph ({len(graph.get('nodes', []))} nodes, {len(graph.get('edges', []))} edges)</h2>
    <table>
      <thead><tr><th>Source</th><th>Relationship</th><th>Target</th><th>Epistemic Label</th><th>Provenance</th></tr></thead>
      <tbody>{edge_rows}</tbody>
    </table>
  </section>

  <section>
    <h2>Analyst Notes</h2>
    <ul>{notes_html}</ul>
  </section>

  {extra_sections_html}

  <footer>
    <p>{esc(PERMANENT_DISCLAIMER)}</p>
  </footer>
</body>
</html>
"""


def export_compliance_dossier_json(mapped: dict[str, Any]) -> str:
    """Serialize Compliance Evidence Mapping to formatted JSON."""
    payload = {
        **mapped,
        "tool_disclaimer": PERMANENT_DISCLAIMER,
    }
    return json.dumps(payload, indent=2)


def export_compliance_dossier_html(mapped: dict[str, Any]) -> str:
    """Render standalone zero-CDN HTML Compliance Evidence Dossier."""
    esc = html.escape
    rows: list[str] = []
    for fw_name, fw_data in mapped.get("frameworks", {}).items():
        fw_label = fw_data.get("display_name", fw_name)
        fw_ver = fw_data.get("version", "")
        for c in fw_data.get("controls", []):
            rows.append(
                f"<tr><td>{esc(fw_label)} {esc(fw_ver)}</td>"
                f"<td><code>{esc(c['control_id'])}</code></td>"
                f"<td>{esc(c['title'])}</td>"
                f"<td><strong>{esc(c['status'])}</strong></td>"
                f"<td>{esc(c['rationale'])}</td></tr>"
            )
    counts = mapped.get("status_counts", {})
    summary_items = " | ".join(
        f"{esc(k)}: {int(v)}" for k, v in counts.items()
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>{esc(APP_NAME)} Compliance Evidence Dossier</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 2rem auto; max-width: 1024px; color: #111827; background: #f8fafc; line-height: 1.5; }}
    header, section, footer {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; border-bottom: 1px solid #e2e8f0; padding: 0.5rem; font-size: 0.9rem; }}
    code {{ background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 3px; }}
    footer {{ font-size: 0.9rem; color: #334155; background: #f1f5f9; text-align: center; }}
  </style>
</head>
<body>
  <header>
    <h1>{esc(APP_NAME)} Compliance Evidence Mapping</h1>
    <p>{esc(mapped.get('disclaimer', ''))}</p>
    <p><strong>Pack Version:</strong> {esc(str(mapped.get('pack_version', '')))} | <strong>Active CVE Packs:</strong> {int(mapped.get('cve_packs_loaded', 0))}</p>
    <p>{summary_items}</p>
  </header>
  <section>
    <table>
      <thead><tr><th>Framework</th><th>Control</th><th>Title</th><th>Status</th><th>Rationale</th></tr></thead>
      <tbody>{''.join(rows)}</tbody>
    </table>
  </section>
  <footer>
    <p>{esc(PERMANENT_DISCLAIMER)}</p>
  </footer>
</body>
</html>
"""
