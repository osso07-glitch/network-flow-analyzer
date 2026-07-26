"""Build and persist analysis reports (Markdown required; HTML optional)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from net_flow_analyzer.config import FINDINGS_DIR
from net_flow_analyzer.export.report_render import render_html_report, render_markdown_report
from net_flow_analyzer.services.detect_service import load_analysis_summary, load_findings
from net_flow_analyzer.services.parse_service import get_source_info, load_parse_report

ReportFmt = Literal["md", "html"]


def _flow_kpis_and_talkers(source_id: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]] | None]:
    """Best-effort explore KPIs for the report; never fail report generation."""
    try:
        from net_flow_analyzer.services.explore_service import (
            flow_summary,
            load_explore_frame,
            top_talkers,
        )

        df = load_explore_frame(source_id)
        kpis = flow_summary(df)
        talkers_df = top_talkers(df, n=5)
        talkers: list[dict[str, Any]] | None = None
        if talkers_df is not None and not talkers_df.empty:
            talkers = talkers_df.to_dict(orient="records")
        return kpis, talkers
    except Exception:  # noqa: BLE001 — report must still render
        return None, None


def render_report(
    analysis_id: str,
    fmt: ReportFmt = "md",
    *,
    write: bool = True,
) -> str | Path:
    """Render report content; optionally write to findings dir.

    Returns path when ``write=True``, otherwise the report string.
    """
    summary = load_analysis_summary(analysis_id)
    if summary is None:
        raise FileNotFoundError(f"No summary for analysis_id={analysis_id}")
    source = get_source_info(summary.source_id)
    parse = load_parse_report(summary.source_id)
    if parse is None:
        raise FileNotFoundError(f"No parse report for source_id={summary.source_id}")
    findings = load_findings(analysis_id)
    flow_kpis, talkers = _flow_kpis_and_talkers(summary.source_id)

    if fmt == "md":
        text = render_markdown_report(
            source=source,
            parse=parse,
            summary=summary,
            findings=findings,
            flow_kpis=flow_kpis,
            top_talkers=talkers,
        )
        name = "report.md"
    elif fmt == "html":
        text = render_html_report(
            source=source,
            parse=parse,
            summary=summary,
            findings=findings,
            flow_kpis=flow_kpis,
            top_talkers=talkers,
        )
        name = "report.html"
    else:
        raise ValueError(f"unsupported report format: {fmt}")

    if not write:
        return text

    out = FINDINGS_DIR / analysis_id / name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    return out
