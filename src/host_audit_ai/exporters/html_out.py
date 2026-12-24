"""Self-contained, air-gapped interactive HTML audit report exporter."""

from __future__ import annotations

import html
from typing import Any

from host_audit_ai.models.finding import DriftStatus, Finding, Severity
from host_audit_ai.models.report import AuditReport, RunDiff
from host_audit_ai.models.triage import TriageReport

_SEVERITY_ORDER = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


def _esc(value: Any) -> str:
    """Strictly HTML-escape untrusted host telemetry for text and attribute contexts."""
    return html.escape(str(value if value is not None else ""), quote=True)


def _render_chains_section(report: AuditReport) -> str:
    if not report.exposure_chains:
        return (
            '<section class="panel" aria-labelledby="chains-heading">'
            '<h2 id="chains-heading">Attack &amp; Exposure Chains</h2>'
            '<p class="muted">No multi-step exposure chains detected.</p>'
            "</section>"
        )

    items: list[str] = []
    for idx, chain in enumerate(report.exposure_chains, start=1):
        sev_low = chain.severity.value.lower()
        flow_nodes = ' <span class="arrow" aria-hidden="true">&rarr;</span> '.join(
            f'<span class="node-pill"><strong>{_esc(n.node_type)}:</strong> {_esc(n.label)}</span>'
            for n in chain.nodes
        )
        fps = ", ".join(
            f"<code>{_esc(fp[:16])}&hellip;</code>" for fp in chain.related_finding_fingerprints
        )
        items.append(
            f'<details class="chain-item" data-testid="chain-item">'
            f"<summary>"
            f'<span class="badge sev-{_esc(sev_low)}">{_esc(chain.severity.value)}</span>'
            f'<span class="summary-title">{idx}. {_esc(chain.title)}</span>'
            f"</summary>"
            f'<div class="details-body">'
            f'<div class="node-flow">{flow_nodes}</div>'
            f'<p class="meta-line"><strong>Chain ID:</strong> <code>{_esc(chain.chain_id)}</code> '
            f"&bull; <strong>Linked Findings ({len(chain.related_finding_fingerprints)}):"
            f"</strong> {fps}</p>"
            f"</div>"
            f"</details>"
        )

    return (
        '<section class="panel accordion" id="chains-accordion" aria-labelledby="chains-heading">'
        '<div class="section-header">'
        '<h2 id="chains-heading">Attack &amp; Exposure Chains</h2>'
        '<button type="button" class="btn-secondary" commandfor="chains-accordion" '
        'command="--toggle-all" aria-expanded="false" data-testid="toggle-all-chains">'
        '<span class="expand">Expand all</span>'
        '<span class="collapse">Collapse all</span>'
        "</button>"
        "</div>" + "\n".join(items) + "</section>"
    )


def _render_triage_section(triage_runs: list[TriageReport] | None) -> str:
    if not triage_runs:
        return ""

    latest = triage_runs[0]
    ts = latest.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")

    ev_rows = (
        "".join(
            "<li>"
            f'<span class="badge {"status-verified" if ev.verified else "status-refuted"}">'
            f"{'VERIFIED' if ev.verified else 'UNVERIFIED'} ({_esc(ev.confidence)})</span> "
            f"<code>{_esc(ev.finding_fingerprint[:16])}&hellip;</code> &mdash; "
            f"{_esc(ev.live_observation)}"
            "</li>"
            for ev in latest.verified_evidence
        )
        or '<li class="muted">No live verification records recorded.</li>'
    )

    adv_rows = (
        "".join(
            "<li>"
            f"<strong>{_esc(adv.cve_id or 'Advisory')}:</strong> {_esc(adv.summary)} "
            + (f"(Fixed: <code>{_esc(adv.fixed_version)}</code>) " if adv.fixed_version else "")
            + f"&mdash; <code>{_esc(adv.reference_url)}</code>"
            "</li>"
            for adv in latest.advisories
        )
        or '<li class="muted">No external CVE advisories queried.</li>'
    )

    art_rows = (
        "".join(
            "<li>"
            f"<code>{_esc(art.filename)}</code> "
            f'<span class="badge sev-info">{_esc(art.language)}</span> '
            f"&mdash; {_esc(art.summary)} "
            + (f"(SHA-256: <code>{_esc(art.sha256[:16])}&hellip;</code>)" if art.sha256 else "")
            + "</li>"
            for art in latest.artifacts
        )
        or '<li class="muted">No remediation artifacts drafted.</li>'
    )

    return (
        '<section class="panel" aria-labelledby="triage-heading" data-testid="triage-section">'
        '<div class="section-header">'
        '<h2 id="triage-heading">Air-Gapped AI Triage &amp; Playbooks</h2>'
        f'<span class="meta-chip">Model: <code>{_esc(latest.llm_model)}</code> '
        f"&bull; {_esc(ts)}</span>"
        "</div>"
        f'<p class="triage-summary" data-testid="triage-executive-summary">'
        f"{_esc(latest.executive_summary)}</p>"
        '<div class="triage-grid">'
        f"<div><h3>Stage 1: Verified Evidence</h3><ul>{ev_rows}</ul></div>"
        f"<div><h3>Stage 2: Threat Advisories</h3><ul>{adv_rows}</ul></div>"
        f"<div><h3>Stage 3: Jailed Remediation Drafts</h3><ul>{art_rows}</ul></div>"
        "</div>"
        "</section>"
    )


def _render_diff_section(diff: RunDiff | None) -> str:
    if diff is None:
        return ""

    waived_fps = {f.fingerprint for f in diff.waived}
    delta_rows: list[tuple[str, Finding]] = [
        *[(DriftStatus.NEW.value, f) for f in diff.new],
        *[(DriftStatus.REGRESSED.value, f) for f in diff.regressed],
        *[
            (DriftStatus.RESOLVED.value, f)
            for f in diff.resolved
            if f.fingerprint not in waived_fps
        ],
        *[(DriftStatus.PERSISTENT.value, f) for f in diff.persistent],
        *[(DriftStatus.WAIVED.value, f) for f in diff.waived],
    ]

    trs = "".join(
        "<tr>"
        f"<th><code>{_esc(f.rule_id)}</code></th>"
        f'<td><span class="badge drift-{_esc(label.lower())}">{_esc(label)}</span></td>'
        f'<td><span class="badge sev-{_esc(f.severity.value.lower())}">'
        f"{_esc(f.severity.value)}</span></td>"
        f"<td><code>{_esc(f.target)}</code></td>"
        f"<td>{_esc(f.title)}</td>"
        "</tr>"
        for label, f in delta_rows
    )

    return (
        '<section class="panel" aria-labelledby="diff-heading" data-testid="diff-section">'
        '<h2 id="diff-heading">Drift Delta</h2>'
        f'<p class="muted">Comparing base <code>{_esc(diff.base_run_id)}</code> &rarr; '
        f"target <code>{_esc(diff.target_run_id)}</code> "
        f"(New: {len(diff.new)}, Regressed: {len(diff.regressed)}, "
        f"Resolved: {len(diff.resolved)}, Persistent: {len(diff.persistent)}, "
        f"Waived: {len(diff.waived)}).</p>"
        '<div tabindex="0" role="region" aria-labelledby="diff-caption" class="table-wrapper">'
        '<table class="data-table diff-table">'
        '<caption id="diff-caption" class="sr-only">Run-to-run finding drift comparison</caption>'
        "<thead><tr><th>Rule</th><th>Drift</th><th>Severity</th><th>Target</th><th>Title</th></tr></thead>"
        f"<tbody>{trs}</tbody>"
        "</table></div></section>"
    )


def _render_finding_row(f: Finding) -> str:
    sev_val = f.severity.value
    sev_low = sev_val.lower()
    is_waived = f.drift_status == DriftStatus.WAIVED
    status_bucket = "waived" if is_waived else "active"
    drift_label = f.drift_status.value if f.drift_status is not None else "NEW"

    ev_blocks = []
    for ev in f.evidence:
        loc = f" ({_esc(ev.path)})" if ev.path else ""
        ev_blocks.append(
            f'<div class="ev-entry"><div class="ev-source">[{_esc(ev.source_section)}]{loc}</div>'
            f"<pre><code>{_esc(ev.snippet)}</code></pre></div>"
        )
    ev_html = "".join(ev_blocks) or '<p class="muted">No raw evidence snippets recorded.</p>'

    refs: list[str] = []
    if f.cis_ref:
        refs.append(f"CIS <code>{_esc(f.cis_ref)}</code>")
    if f.mitre_attack:
        refs.append("MITRE " + ", ".join(f"<code>{_esc(m)}</code>" for m in f.mitre_attack))
    refs_str = " &bull; ".join(refs) if refs else "None"

    waiver_html = (
        f'<p class="waiver-note"><strong>Waiver:</strong> {_esc(f.waiver_reason)}</p>'
        if f.waiver_reason
        else ""
    )

    search_blob = _esc(
        f"{f.rule_id} {f.category} {f.target} {f.title} {f.actual} {f.expected}".lower()
    )

    return (
        f'<tr data-testid="finding-row" data-severity="{_esc(sev_val)}" '
        f'data-category="{_esc(f.category.lower())}" data-status="{status_bucket}" '
        f'data-search="{search_blob}">'
        f"<th><code>{_esc(f.rule_id)}</code></th>"
        f'<td><span class="badge sev-{_esc(sev_low)}">{_esc(sev_val)}</span></td>'
        f"<td>{_esc(f.category)}</td>"
        f"<td><code>{_esc(f.target)}</code></td>"
        f'<td><span class="badge drift-{_esc(drift_label.lower())}">{_esc(drift_label)}</span></td>'
        "<td>"
        f'<details class="finding-details">'
        f"<summary>{_esc(f.title)}</summary>"
        f'<div class="details-body">'
        f"<p><strong>Expected:</strong> {_esc(f.expected)}<br>"
        f"<strong>Actual:</strong> {_esc(f.actual)}</p>"
        f"{waiver_html}"
        f'<p class="meta-line"><strong>References:</strong> {refs_str} &bull; '
        f"<strong>Fingerprint:</strong> <code>{_esc(f.fingerprint)}</code></p>"
        f"{ev_html}"
        f"</div></details>"
        "</td></tr>"
    )


def export_html(
    report: AuditReport,
    *,
    diff: RunDiff | None = None,
    triage_runs: list[TriageReport] | None = None,
) -> str:
    """Render a self-contained, CSP-locked interactive HTML security audit report."""
    timestamp = report.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    counts = report.summary.counts_by_severity
    categories = sorted({f.category.lower() for f in report.findings})

    cat_options = '<option value="ALL">All categories</option>' + "".join(
        f'<option value="{_esc(c)}">{_esc(c)}</option>' for c in categories
    )

    sev_buttons = [
        '<button type="button" class="filter-pill active" data-sev-filter="ALL" '
        'aria-pressed="true">All '
        f"({len(report.findings)})</button>"
    ]
    for sev in _SEVERITY_ORDER:
        total_for_sev = sum(1 for f in report.findings if f.severity == sev)
        sev_buttons.append(
            f'<button type="button" class="filter-pill" data-sev-filter="{_esc(sev.value)}" '
            f'aria-pressed="false">{_esc(sev.value)} ({total_for_sev})</button>'
        )

    rows_html = "\n".join(_render_finding_row(f) for f in report.findings)
    degraded_banner = (
        '<div class="degraded-banner" role="status" data-testid="degraded-banner">'
        "<strong>Degraded Mode:</strong> Collector executed without root privileges; "
        "privileged sections may be partial.</div>"
        if report.degraded_mode
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta
    http-equiv="Content-Security-Policy"
    content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';"
  >
  <meta name="color-scheme" content="light dark">
  <script>
    try {{
      const saved = localStorage.getItem("host-audit-color-scheme");
      if (saved === "light" || saved === "dark") {{
        document.querySelector('meta[name="color-scheme"]').content = saved;
      }}
    }} catch {{}}
  </script>
  <title>Host Security Audit — {_esc(report.hostname)}</title>
  <style>
    :root {{
      --bg-light: #f6f8fa;
      --bg-dark: #0d1117;
      --surface-light: #ffffff;
      --surface-dark: #161b22;
      --surface-alt-light: #f0f3f6;
      --surface-alt-dark: #21262d;
      --text-light: #1f2328;
      --text-dark: #e6edf3;
      --muted-light: #59636e;
      --muted-dark: #8b949e;
      --border-light: #d0d7de;
      --border-dark: #30363d;
      --accent-light: #0969da;
      --accent-dark: #58a6ff;

      --bg: var(--bg-light);
      --surface: var(--surface-light);
      --surface-alt: var(--surface-alt-light);
      --text: var(--text-light);
      --muted: var(--muted-light);
      --border: var(--border-light);
      --accent: var(--accent-light);

      @media (prefers-color-scheme: dark) {{
        --bg: var(--bg-dark);
        --surface: var(--surface-dark);
        --surface-alt: var(--surface-alt-dark);
        --text: var(--text-dark);
        --muted: var(--muted-dark);
        --border: var(--border-dark);
        --accent: var(--accent-dark);
      }}

      @supports (color: light-dark(white, black)) {{
        --bg: light-dark(var(--bg-light), var(--bg-dark));
        --surface: light-dark(var(--surface-light), var(--surface-dark));
        --surface-alt: light-dark(var(--surface-alt-light), var(--surface-alt-dark));
        --text: light-dark(var(--text-light), var(--text-dark));
        --muted: light-dark(var(--muted-light), var(--muted-dark));
        --border: light-dark(var(--border-light), var(--border-dark));
        --accent: light-dark(var(--accent-light), var(--accent-dark));
      }}

      color-scheme: light dark;
      accent-color: var(--accent);

      &:has(> head > meta[name="color-scheme"][content="dark"]) {{
        color-scheme: dark;
      }}
      &:has(> head > meta[name="color-scheme"][content="light"]) {{
        color-scheme: light;
      }}
    }}

    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{
      max-inline-size: 1280px;
      margin-inline: auto;
      padding: 1.5rem;
    }}
    header.top-bar {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 1rem;
      margin-block-end: 1.25rem;
    }}
    h1 {{ margin: 0 0 0.25rem; font-size: 1.6rem; }}
    h2 {{ margin: 0; font-size: 1.2rem; }}
    h3 {{ margin: 0 0 0.5rem; font-size: 1rem; }}
    .subtitle {{ color: var(--muted); font-size: 0.9rem; margin: 0; }}
    code, pre {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.85rem;
    }}
    pre {{
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.75rem;
      overflow-x: auto;
      margin: 0.35rem 0 0;
    }}
    .degraded-banner {{
      background: rgba(210, 153, 34, 0.15);
      border: 1px solid #d29922;
      border-radius: 8px;
      padding: 0.75rem 1rem;
      margin-block-end: 1.25rem;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 0.75rem;
      margin-block-end: 1.25rem;
    }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.85rem 1rem;
    }}
    .kpi-label {{
      color: var(--muted);
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    .kpi-value {{ font-size: 1.65rem; font-weight: 700; margin-block-start: 0.15rem; }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.25rem;
      margin-block-end: 1.25rem;
    }}
    .section-header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      margin-block-end: 1rem;
    }}
    .btn-secondary, .filter-pill {{
      background: var(--surface-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.4rem 0.75rem;
      font-size: 0.85rem;
      cursor: pointer;
    }}
    .filter-pill.active, .filter-pill[aria-pressed="true"] {{
      background: var(--accent);
      color: #ffffff;
      border-color: var(--accent);
    }}
    [command="--toggle-all"][aria-expanded="true"] .expand,
    [command="--toggle-all"][aria-expanded="false"] .collapse {{
      display: none;
    }}
    .toolbar {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.65rem;
      align-items: center;
      margin-block-end: 1rem;
    }}
    .pill-group {{ display: flex; flex-wrap: wrap; gap: 0.4rem; }}
    input[type="search"], select {{
      background: var(--surface-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.42rem 0.65rem;
      font-size: 0.88rem;
    }}
    input[type="search"] {{ min-inline-size: 220px; flex: 1; }}
    .badge {{
      display: inline-block;
      padding: 0.15rem 0.5rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.02em;
    }}
    .sev-critical {{ background: #cf222e; color: #ffffff; }}
    .sev-high {{ background: #bc4c00; color: #ffffff; }}
    .sev-medium {{ background: #9a6700; color: #ffffff; }}
    .sev-low {{ background: #0969da; color: #ffffff; }}
    .sev-info {{ background: #57606a; color: #ffffff; }}
    .drift-new, .drift-regressed {{
      background: rgba(207, 34, 46, 0.16);
      color: var(--text);
      border: 1px solid #cf222e;
    }}
    .drift-resolved, .status-verified {{
      background: rgba(26, 127, 55, 0.18);
      color: var(--text);
      border: 1px solid #1a7f37;
    }}
    .drift-waived, .drift-persistent, .drift-waiver_expired, .status-refuted {{
      background: var(--surface-alt);
      color: var(--text);
      border: 1px solid var(--border);
    }}
    .table-wrapper {{
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(680px, 80vh);
      container-type: inline-size;
      border: 1px solid var(--border);
      border-radius: 6px;
    }}
    table.data-table {{
      inline-size: 100%;
      border-collapse: separate;
      border-spacing: 0;
      --label-2: "Severity";
      --label-3: "Category";
      --label-4: "Target";
      --label-5: "Status";
      --label-6: "Details";
    }}
    table.data-table thead {{
      position: sticky;
      inset-block-start: 0;
      z-index: 2;
      background: var(--surface-alt);
    }}
    table.data-table th, table.data-table td {{
      text-align: start;
      padding: 0.65rem 0.75rem;
      border-block-end: 1px solid var(--border);
      vertical-align: top;
    }}
    table.data-table tbody th {{
      position: sticky;
      inset-inline-start: 0;
      background: var(--surface);
      z-index: 1;
      white-space: nowrap;
    }}
    @container (width < 640px) {{
      table.data-table, table.data-table thead, table.data-table tbody,
      table.data-table tr, table.data-table th, table.data-table td {{
        display: block;
      }}
      table.data-table thead {{ display: none; }}
      table.data-table tr {{
        border-block-end: 2px solid var(--border);
        padding-block: 0.35rem;
      }}
      table.data-table tbody th {{
        position: sticky;
        inset-block-start: 0;
        background: var(--surface-alt);
      }}
      table.data-table td:nth-child(2)::before {{ content: var(--label-2) ": "; font-weight: 600; }}
      table.data-table td:nth-child(3)::before {{ content: var(--label-3) ": "; font-weight: 600; }}
      table.data-table td:nth-child(4)::before {{ content: var(--label-4) ": "; font-weight: 600; }}
      table.data-table td:nth-child(5)::before {{ content: var(--label-5) ": "; font-weight: 600; }}
      table.data-table td:nth-child(6)::before {{ content: var(--label-6) ": "; font-weight: 600; }}
    }}
    details > summary {{
      cursor: pointer;
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }}
    details::details-content {{
      interpolate-size: allow-keywords;
      overflow: clip;
      contain: layout;
    }}
    details:not([open])::details-content {{
      block-size: 0;
    }}
    @media (prefers-reduced-motion: no-preference) {{
      details::details-content {{
        transition: block-size 0.2s ease-in-out, content-visibility 0.2s ease-in-out;
        transition-behavior: allow-discrete;
      }}
    }}
    .chain-item {{
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.65rem 0.85rem;
      margin-block-end: 0.6rem;
    }}
    .details-body {{ padding-block-start: 0.6rem; font-weight: 400; }}
    .node-flow {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.4rem;
      margin-block-end: 0.5rem;
    }}
    .node-pill {{
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.2rem 0.55rem;
      font-size: 0.82rem;
    }}
    .triage-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 1rem;
      margin-block-start: 1rem;
    }}
    .meta-line, .muted {{ color: var(--muted); font-size: 0.88rem; }}
    .meta-chip {{ font-size: 0.85rem; color: var(--muted); }}
    .ev-source {{ font-size: 0.8rem; color: var(--muted); margin-block-top: 0.4rem; }}
    .sr-only {{
      position: absolute;
      inline-size: 1px;
      block-size: 1px;
      overflow: hidden;
      clip-path: inset(50%);
      white-space: nowrap;
    }}
    tr[hidden] {{ display: none !important; }}
  </style>
</head>
<body>
  <div class="container">
    <header class="top-bar">
      <div>
        <h1>Host Security Audit: <code>{_esc(report.hostname)}</code></h1>
        <p class="subtitle">
          Run <code>{_esc(report.run_id)}</code> &bull;
          Baseline <code>{_esc(report.baseline_name)}</code> &bull;
          {_esc(timestamp)} &bull;
          Snapshot <code>{_esc(report.snapshot_hash[:16])}&hellip;</code>
        </p>
      </div>
      <button type="button" class="btn-secondary" id="theme-toggle" data-testid="theme-toggle">
        Toggle theme
      </button>
    </header>

    {degraded_banner}

    <section class="kpi-grid" aria-label="Audit severity summary">
      <div class="kpi-card">
        <div class="kpi-label">Active Findings</div>
        <div class="kpi-value" data-testid="kpi-active">{report.summary.total_findings}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Critical</div>
        <div class="kpi-value" data-testid="kpi-critical">{counts.get(Severity.CRITICAL, 0)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">High</div>
        <div class="kpi-value" data-testid="kpi-high">{counts.get(Severity.HIGH, 0)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Medium</div>
        <div class="kpi-value" data-testid="kpi-medium">{counts.get(Severity.MEDIUM, 0)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Attack Chains</div>
        <div class="kpi-value" data-testid="kpi-chains">{report.summary.exposure_chain_count}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Waived</div>
        <div class="kpi-value" data-testid="kpi-waived">{report.summary.waived_count}</div>
      </div>
    </section>

    {_render_triage_section(triage_runs)}
    {_render_chains_section(report)}
    {_render_diff_section(diff)}

    <section class="panel" aria-labelledby="findings-heading">
      <div class="section-header">
        <h2 id="findings-heading">Deterministic Findings</h2>
        <span class="meta-chip" id="visible-count" data-testid="visible-count" aria-live="polite">
          Showing {len(report.findings)} of {len(report.findings)} findings
        </span>
      </div>

      <div class="toolbar" role="search" aria-label="Filter findings">
        <div class="pill-group" role="group" aria-label="Filter by severity">
          {"".join(sev_buttons)}
        </div>
        <label class="sr-only" for="category-filter">Category</label>
        <select id="category-filter" data-testid="category-filter">
          {cat_options}
        </select>
        <label class="sr-only" for="status-filter">Status</label>
        <select id="status-filter" data-testid="status-filter">
          <option value="ALL">All statuses</option>
          <option value="active">Active only</option>
          <option value="waived">Waived only</option>
        </select>
        <label class="sr-only" for="finding-search">Search findings</label>
        <input
          type="search"
          id="finding-search"
          data-testid="finding-search"
          placeholder="Filter by rule, target, or keyword..."
        >
      </div>

      <div tabindex="0" role="region" aria-labelledby="findings-caption" class="table-wrapper">
        <table class="data-table" id="findings-table">
          <caption id="findings-caption" class="sr-only">
            Security audit findings and evidence
          </caption>
          <thead>
            <tr>
              <th>Rule</th>
              <th>Severity</th>
              <th>Category</th>
              <th>Target</th>
              <th>Status</th>
              <th>Finding &amp; Evidence</th>
            </tr>
          </thead>
          <tbody>
            {rows_html}
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <script>
    (() => {{
      // 1. Two-state color-scheme toggle preserving system revert semantics
      const metaScheme = document.querySelector('meta[name="color-scheme"]');
      const themeBtn = document.getElementById("theme-toggle");
      if (themeBtn && metaScheme) {{
        themeBtn.addEventListener("click", () => {{
          const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
          const sysScheme = sysDark ? "dark" : "light";
          let stored = null;
          try {{ stored = localStorage.getItem("host-audit-color-scheme"); }} catch {{}}
          const current = (stored === "light" || stored === "dark") ? stored : sysScheme;
          const target = current === "dark" ? "light" : "dark";
          if (target === sysScheme) {{
            try {{ localStorage.removeItem("host-audit-color-scheme"); }} catch {{}}
            metaScheme.content = "light dark";
          }} else {{
            try {{ localStorage.setItem("host-audit-color-scheme", target); }} catch {{}}
            metaScheme.content = target;
          }}
        }});
      }}

      // 2. Accordion Expand/Collapse All (invoker commands + feature-detected fallback)
      const toggleAccordion = (accordion, button) => {{
        const expand = button.getAttribute("aria-expanded") !== "true";
        for (const d of accordion.querySelectorAll(":scope > details")) {{
          d.open = expand;
        }}
        button.setAttribute("aria-expanded", String(expand));
      }};
      document.addEventListener("command", (event) => {{
        if (event.command !== "--toggle-all") return;
        toggleAccordion(event.target, event.source);
      }}, {{ capture: true }});
      if (!Object.hasOwn(HTMLButtonElement.prototype, "commandForElement")) {{
        for (const btn of document.querySelectorAll('[command="--toggle-all"]')) {{
          btn.addEventListener("click", () => {{
            const targetId = btn.getAttribute("commandfor");
            const acc = targetId ? document.getElementById(targetId) : null;
            if (acc) toggleAccordion(acc, btn);
          }});
        }}
      }}
      document.addEventListener("toggle", (event) => {{
        const target = event.target;
        const isAccDetails =
          target instanceof HTMLDetailsElement && target.matches(".accordion > details");
        if (!isAccDetails) return;
        const accordion = target.parentElement;
        const button = accordion?.querySelector('[command="--toggle-all"]');
        if (!accordion || !button) return;
        const items = Array.from(accordion.querySelectorAll(":scope > details"));
        button.setAttribute("aria-expanded", String(items.every((d) => d.open)));
      }}, {{ capture: true }});

      // 3. Interactive finding filters
      let activeSev = "ALL";
      const pills = Array.from(document.querySelectorAll("[data-sev-filter]"));
      const catSelect = document.getElementById("category-filter");
      const statusSelect = document.getElementById("status-filter");
      const searchInput = document.getElementById("finding-search");
      const rows = Array.from(
        document.querySelectorAll('#findings-table tbody tr[data-testid="finding-row"]')
      );
      const countEl = document.getElementById("visible-count");

      const applyFilters = () => {{
        const cat = catSelect ? catSelect.value : "ALL";
        const st = statusSelect ? statusSelect.value : "ALL";
        const query = (searchInput ? searchInput.value : "").trim().toLowerCase();
        let shown = 0;
        for (const row of rows) {{
          const matchSev = activeSev === "ALL" || row.dataset.severity === activeSev;
          const matchCat = cat === "ALL" || row.dataset.category === cat;
          const matchSt = st === "ALL" || row.dataset.status === st;
          const matchQ = !query || (row.dataset.search || "").includes(query);
          const visible = matchSev && matchCat && matchSt && matchQ;
          row.hidden = !visible;
          if (visible) shown += 1;
        }}
        if (countEl) {{
          countEl.textContent = `Showing ${{shown}} of ${{rows.length}} findings`;
        }}
      }};

      for (const pill of pills) {{
        pill.addEventListener("click", () => {{
          activeSev = pill.getAttribute("data-sev-filter") || "ALL";
          for (const p of pills) {{
            const isSel = p === pill;
            p.classList.toggle("active", isSel);
            p.setAttribute("aria-pressed", String(isSel));
          }}
          applyFilters();
        }});
      }}
      catSelect?.addEventListener("change", applyFilters);
      statusSelect?.addEventListener("change", applyFilters);
      searchInput?.addEventListener("input", applyFilters);
    }})();
  </script>
</body>
</html>
"""
