"""Markdown (required) and HTML (optional) report rendering with escaping."""

from __future__ import annotations

import html
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from net_flow_analyzer import __version__
from net_flow_analyzer.core.models import AnalysisSummary, Finding, ParseReport, SourceInfo


def _esc(value: Any) -> str:
    """Escape for HTML; also safe for MD when used for untrusted log fragments."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _md_inline(value: Any) -> str:
    """Sanitize for Markdown inline text (strip control chars that break MD)."""
    if value is None:
        return ""
    s = str(value).replace("\n", " ").replace("\r", " ")
    # Escape HTML so raw flow fragments never inject when MD is viewed as HTML
    return html.escape(s, quote=False)


def findings_by_entity(findings: list[Finding]) -> dict[str, list[Finding]]:
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        groups[f.entity_id or "(unknown)"].append(f)
    return dict(sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])))


def render_markdown_report(
    *,
    source: SourceInfo | dict[str, Any],
    parse: ParseReport | dict[str, Any],
    summary: AnalysisSummary | dict[str, Any],
    findings: list[Finding],
    flow_kpis: dict[str, Any] | None = None,
    top_talkers: list[dict[str, Any]] | None = None,
) -> str:
    src = source if isinstance(source, dict) else source.to_dict()
    pr = parse if isinstance(parse, dict) else parse.to_dict()
    sm = summary if isinstance(summary, dict) else summary.to_dict()

    now = datetime.now(timezone.utc).isoformat()
    lines: list[str] = []
    lines.append("# Network Flow Analyzer — Analysis Report")
    lines.append("")
    lines.append(f"- **Generated:** {_md_inline(now)}")
    lines.append(f"- **Analyzer version:** {_md_inline(sm.get('analyzer_version') or __version__)}")
    lines.append(f"- **Analysis ID:** `{_md_inline(sm.get('analysis_id'))}`")
    lines.append(f"- **Status:** {_md_inline(sm.get('status'))}")
    lines.append("")
    lines.append("## Source")
    lines.append("")
    lines.append(f"- **File:** {_md_inline(src.get('original_name'))}")
    lines.append(f"- **Source ID:** `{_md_inline(src.get('source_id'))}`")
    lines.append(f"- **Bytes:** {src.get('n_bytes', '—')}")
    lines.append(f"- **Format:** {_md_inline(src.get('format'))}")
    lines.append(f"- **Timezone:** {_md_inline(src.get('tz_name'))}")
    lines.append("")
    lines.append("## Parse quality")
    lines.append("")
    lines.append(f"- **Parser:** `{_md_inline(pr.get('parser_id'))}`")
    lines.append(f"- **Flows:** {pr.get('n_flows', '—')}")
    lines.append(f"- **Unparsed:** {pr.get('n_unparsed', '—')} (rate {pr.get('unparsed_rate', 0):.1%})")
    lines.append(f"- **Flows SHA-256:** `{_md_inline(pr.get('flows_sha256'))}`")
    if pr.get("warnings"):
        lines.append(f"- **Parse warnings:** {_md_inline('; '.join(pr['warnings']))}")
    lines.append("")

    # Flow KPIs (optional; filled by report_service when flows are available)
    if flow_kpis:
        lines.append("## Flow KPIs")
        lines.append("")
        lines.append(f"- **n_flows:** {flow_kpis.get('n_flows', '—')}")
        lines.append(f"- **Unique src:** {flow_kpis.get('n_unique_src', '—')}")
        lines.append(f"- **Unique dst:** {flow_kpis.get('n_unique_dst', '—')}")
        lines.append(f"- **Sum bytes:** {flow_kpis.get('sum_bytes', '—')}")
        if flow_kpis.get("t_min") or flow_kpis.get("t_max"):
            lines.append(
                f"- **Time span:** {_md_inline(flow_kpis.get('t_min'))} → "
                f"{_md_inline(flow_kpis.get('t_max'))}"
            )
        lines.append("")
        if top_talkers:
            lines.append("### Top talkers (src_ip / originator)")
            lines.append("")
            for row in top_talkers[:10]:
                ip = _md_inline(row.get("src_ip") or row.get("ip") or "")
                n = row.get("flows", row.get("n_flows", row.get("count", "—")))
                b = row.get("bytes_total", row.get("sum_bytes", "—"))
                lines.append(f"- `{ip}`: flows={n}, bytes={b}")
            lines.append("")

    lines.append("## Findings overview")
    lines.append("")
    lines.append(f"- **Total findings:** {sm.get('n_findings', len(findings))}")
    by_sev = sm.get("by_severity") or {}
    if by_sev:
        lines.append("- **By severity:** " + ", ".join(f"{k}={v}" for k, v in sorted(by_sev.items())))
    by_det = sm.get("by_detector") or {}
    if by_det:
        lines.append("- **By detector:** " + ", ".join(f"`{k}`={v}" for k, v in sorted(by_det.items())))
    if sm.get("warnings"):
        lines.append(f"- **Analysis warnings:** {_md_inline('; '.join(sm['warnings']))}")
    lines.append("")

    groups = findings_by_entity(findings)
    lines.append("## Findings by entity")
    lines.append("")
    if not findings:
        lines.append("_No findings._")
        lines.append("")
    else:
        for entity, flist in groups.items():
            lines.append(f"### Entity: `{_md_inline(entity)}` ({len(flist)} finding(s))")
            lines.append("")
            for f in flist:
                lines.append(
                    f"#### [{_md_inline(f.severity)}] {_md_inline(f.title)}"
                )
                lines.append("")
                lines.append(f"- **Detector:** `{_md_inline(f.detector_id)}`")
                lines.append(f"- **Confidence:** {f.confidence:.2f}")
                lines.append(
                    f"- **Window:** {_md_inline(f.t_start.isoformat() if f.t_start else '')} → "
                    f"{_md_inline(f.t_end.isoformat() if f.t_end else '')}"
                )
                lines.append(f"- **Description:** {_md_inline(f.description)}")
                if f.metrics:
                    metrics_s = ", ".join(f"{k}={v}" for k, v in f.metrics.items())
                    lines.append(f"- **Metrics:** {_md_inline(metrics_s)}")
                if f.evidence:
                    lines.append("- **Evidence:**")
                    for k, v in f.evidence.items():
                        lines.append(f"  - `{_md_inline(k)}`: {_md_inline(v)}")
                if f.flow_ids:
                    sample = ", ".join(_md_inline(e) for e in f.flow_ids[:10])
                    lines.append(f"- **Sample flow_ids:** {sample}")
                if f.flow_count:
                    lines.append(f"- **Flow count:** {f.flow_count}")
                lines.append("")

    lines.append("## Method appendix")
    lines.append("")
    lines.append(
        "Detections use **rules + statistics only** (no ML). "
        "Port/host scans use sliding windows with two-pointer aggregation. "
        "Volume spikes use leave-one-out or MAD baselines. "
        "Rare destinations use prevalence thresholds. "
        "Long-lived connections use duration thresholds. "
        "v0.1 does not collapse findings across detectors — Report groups by entity."
    )
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "_Confidential: this report may contain IP addresses, ports, and hostnames. "
        "Handle as sensitive. Generated locally; no telemetry._"
    )
    lines.append("")
    return "\n".join(lines)


def render_html_report(
    *,
    source: SourceInfo | dict[str, Any],
    parse: ParseReport | dict[str, Any],
    summary: AnalysisSummary | dict[str, Any],
    findings: list[Finding],
    flow_kpis: dict[str, Any] | None = None,
    top_talkers: list[dict[str, Any]] | None = None,
) -> str:
    """HTML report — all event/flow-derived fields go through html.escape."""
    src = source if isinstance(source, dict) else source.to_dict()
    pr = parse if isinstance(parse, dict) else parse.to_dict()
    sm = summary if isinstance(summary, dict) else summary.to_dict()
    now = datetime.now(timezone.utc).isoformat()

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8"/>',
        f"<title>{_esc('Network Flow Analyzer Report')}</title>",
        "<style>"
        "body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;}"
        "h1,h2,h3{color:#1a1a1a} .sev-high,.sev-critical{color:#b00020}"
        "table{border-collapse:collapse;width:100%} td,th{border:1px solid #ccc;padding:6px}"
        "code{background:#f4f4f4;padding:1px 4px} footer{color:#666;margin-top:2rem;font-size:0.9rem}"
        "</style></head><body>",
        f"<h1>{_esc('Network Flow Analyzer — Analysis Report')}</h1>",
        f"<p><strong>Generated:</strong> {_esc(now)} · "
        f"<strong>Version:</strong> {_esc(sm.get('analyzer_version') or __version__)} · "
        f"<strong>Status:</strong> {_esc(sm.get('status'))}</p>",
        f"<h2>{_esc('Source')}</h2>",
        "<ul>",
        f"<li><strong>File:</strong> {_esc(src.get('original_name'))}</li>",
        f"<li><strong>Source ID:</strong> <code>{_esc(src.get('source_id'))}</code></li>",
        f"<li><strong>Flows:</strong> {_esc(pr.get('n_flows'))} · "
        f"<strong>Unparsed:</strong> {_esc(pr.get('n_unparsed'))}</li>",
        "</ul>",
    ]

    if flow_kpis:
        parts.append(f"<h2>{_esc('Flow KPIs')}</h2>")
        parts.append("<ul>")
        parts.append(f"<li><strong>n_flows:</strong> {_esc(flow_kpis.get('n_flows'))}</li>")
        parts.append(f"<li><strong>Unique src:</strong> {_esc(flow_kpis.get('n_unique_src'))}</li>")
        parts.append(f"<li><strong>Unique dst:</strong> {_esc(flow_kpis.get('n_unique_dst'))}</li>")
        parts.append(f"<li><strong>Sum bytes:</strong> {_esc(flow_kpis.get('sum_bytes'))}</li>")
        parts.append("</ul>")
        if top_talkers:
            parts.append(f"<h3>{_esc('Top talkers')}</h3><ul>")
            for row in top_talkers[:10]:
                ip = row.get("src_ip") or row.get("ip") or ""
                n = row.get("flows", row.get("n_flows", row.get("count", "")))
                parts.append(f"<li><code>{_esc(ip)}</code>: flows={_esc(n)}</li>")
            parts.append("</ul>")

    parts.append(
        f"<h2>{_esc('Findings')} ({_esc(sm.get('n_findings', len(findings)))})</h2>"
    )

    if not findings:
        parts.append(f"<p><em>{_esc('No findings.')}</em></p>")
    else:
        for entity, flist in findings_by_entity(findings).items():
            parts.append(f"<h3>{_esc('Entity')}: <code>{_esc(entity)}</code></h3>")
            for f in flist:
                sev_class = f"sev-{_esc(f.severity)}"
                parts.append(f'<div class="finding {sev_class}">')
                parts.append(f"<h4>[{_esc(f.severity)}] {_esc(f.title)}</h4>")
                parts.append(f"<p>{_esc(f.description)}</p>")
                parts.append("<ul>")
                parts.append(f"<li><strong>Detector:</strong> <code>{_esc(f.detector_id)}</code></li>")
                parts.append(f"<li><strong>Confidence:</strong> {_esc(f'{f.confidence:.2f}')}</li>")
                if f.metrics:
                    parts.append(
                        f"<li><strong>Metrics:</strong> {_esc(str(f.metrics))}</li>"
                    )
                if f.evidence:
                    parts.append(
                        f"<li><strong>Evidence:</strong> {_esc(str(f.evidence))}</li>"
                    )
                if f.flow_count:
                    parts.append(
                        f"<li><strong>Flow count:</strong> {_esc(f.flow_count)}</li>"
                    )
                parts.append("</ul></div>")

    parts.extend(
        [
            f"<h2>{_esc('Method appendix')}</h2>",
            f"<p>{_esc('Rules + statistics only (no ML). Local processing; no telemetry.')}</p>",
            "<footer>",
            _esc(
                "Confidential: may contain IP addresses, ports, and hostnames. Handle as sensitive."
            ),
            "</footer>",
            "</body></html>",
        ]
    )
    return "\n".join(parts)
