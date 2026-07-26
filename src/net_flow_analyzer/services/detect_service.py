"""Run detectors, dual-write findings, produce AnalysisSummary (K14, K23)."""

from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from net_flow_analyzer import __version__
from net_flow_analyzer.config import FINDINGS_DIR, ensure_runtime_dirs
from net_flow_analyzer.core.codecs import (
    findings_from_jsonable,
    findings_to_frame,
    findings_to_jsonable,
    frame_to_findings,
)
from net_flow_analyzer.core.ids import make_analysis_id
from net_flow_analyzer.core.models import AnalysisConfig, AnalysisContext, AnalysisSummary, Finding, utc_now_iso
from net_flow_analyzer.detectors.registry import (
    ensure_catalog_loaded,
    get_detector,
    list_detectors,
)
from net_flow_analyzer.meta.db import log_analysis
from net_flow_analyzer.services.parse_service import DETECT_COLUMNS, load_flows, load_parse_report

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Statistical detectors without Spec-level requires_min_flows use min_flows_for_stats.
_STAT_FLOOR_CATEGORIES = frozenset({"statistical"})


def _findings_dir(analysis_id: str) -> Path:
    return FINDINGS_DIR / analysis_id


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_ORDER.get(str(f.severity), 9),
            f.detector_id,
            f.entity_id,
            f.t_start.isoformat() if f.t_start else "",
        ),
    )


def _default_detector_ids() -> list[str]:
    ensure_catalog_loaded()
    return [d.id for d in list_detectors() if d.default_enabled]


def _apply_global_filters(df: "pd.DataFrame", config: AnalysisConfig) -> "pd.DataFrame":  # noqa: F821
    """Apply AnalysisConfig filters once (K23) before any detector."""
    out = df
    if config.exclude_private_src and "is_private_src" in out.columns:
        out = out.loc[~out["is_private_src"].fillna(False)]
    if config.exclude_private_dst and "is_private_dst" in out.columns:
        out = out.loc[~out["is_private_dst"].fillna(False)]
    if config.only_outbound and "direction" in out.columns:
        out = out.loc[out["direction"].astype(str).isin(("outbound", "external"))]
    return out


def run_analysis(
    source_id: str,
    config: AnalysisConfig | None = None,
    *,
    analysis_id: str | None = None,
) -> AnalysisSummary:
    """Load flows (column-subset), run selected detectors, dual-write findings.

    Dual-write order (K14):
      analysis_config.json → findings.parquet+fsync → findings.json →
      summary.json → SQLite always (ok|warn|error).
    Global filters applied once (K23) before the detector loop.
    """
    ensure_runtime_dirs()
    ensure_catalog_loaded()

    parse_report = load_parse_report(source_id)
    if parse_report is None:
        raise FileNotFoundError(
            f"No parse report for source_id={source_id}; run parse_source first"
        )

    if config is None:
        config = AnalysisConfig(source_id=source_id)
    else:
        config.source_id = source_id

    detector_ids = list(config.detector_ids) if config.detector_ids else _default_detector_ids()
    aid = analysis_id or make_analysis_id()
    out_dir = _findings_dir(aid)
    out_dir.mkdir(parents=True, exist_ok=True)

    # (1) analysis_config.json FIRST — pins lineage before findings materialize
    config_path = out_dir / "analysis_config.json"
    config_payload = config.to_dict()
    config_payload["analysis_id"] = aid
    config_payload["parse_job_id"] = parse_report.parse_job_id
    config_payload["flows_sha256"] = parse_report.flows_sha256
    config_path.write_text(json.dumps(config_payload, indent=2), encoding="utf-8")

    ctx = AnalysisContext.from_config(config, analysis_id=aid)
    t0 = time.perf_counter()
    warnings: list[str] = []
    findings: list[Finding] = []
    status = "ok"

    try:
        df = load_flows(source_id, columns=DETECT_COLUMNS)
        df = _apply_global_filters(df, config)

        for did in detector_ids:
            try:
                spec = get_detector(did)
            except KeyError:
                warnings.append(f"unknown_detector:{did}")
                continue
            if spec.apply is None:
                warnings.append(f"detector_not_implemented:{did}")
                continue

            n = len(df)
            if spec.requires_min_flows is not None and n < spec.requires_min_flows:
                warnings.append(
                    f"{did} skipped: n_flows={n} < requires_min_flows={spec.requires_min_flows}"
                )
                continue
            if (
                spec.requires_min_flows is None
                and spec.category in _STAT_FLOOR_CATEGORIES
                and n < config.min_flows_for_stats
            ):
                warnings.append(
                    f"{did} skipped: n_flows={n} < min_flows_for_stats={config.min_flows_for_stats}"
                )
                continue

            overrides = (config.params or {}).get(did) or {}
            params = spec.resolve_params(overrides)
            try:
                batch = spec.apply(df, params, ctx) or []
                findings.extend(batch)
            except Exception as exc:  # noqa: BLE001 — isolate detector failures
                warnings.append(f"{did} error: {exc}")
                status = "warn"

        # Fold detector-appended context warnings
        for w in ctx.warnings:
            if w not in warnings:
                warnings.append(w)

        findings = _sort_findings(findings)

        # (2) findings.parquet + best-effort fsync
        parquet_path = out_dir / "findings.parquet"
        frame = findings_to_frame(findings)
        frame.to_parquet(parquet_path, index=False)
        try:
            with parquet_path.open("rb") as fh:
                fh.flush()
                import os

                os.fsync(fh.fileno())
        except OSError:
            pass

        # (3) findings.json
        json_path = out_dir / "findings.json"
        json_path.write_text(
            json.dumps(findings_to_jsonable(findings), indent=2, default=str),
            encoding="utf-8",
        )

        by_detector = dict(Counter(f.detector_id for f in findings))
        by_severity = dict(Counter(str(f.severity) for f in findings))
        duration_ms = int((time.perf_counter() - t0) * 1000)
        if warnings and status == "ok":
            status = "warn"

        summary = AnalysisSummary(
            analysis_id=aid,
            source_id=source_id,
            parse_job_id=parse_report.parse_job_id,
            flows_sha256=parse_report.flows_sha256,
            status=status,
            n_findings=len(findings),
            by_detector=by_detector,
            by_severity=by_severity,
            duration_ms=duration_ms,
            warnings=warnings,
            findings_path=str(out_dir.resolve()),
            config_path=str(config_path.resolve()),
            analyzer_version=__version__,
            created_at=utc_now_iso(),
        )

        # (4) summary.json
        summary_path = out_dir / "summary.json"
        summary_path.write_text(json.dumps(summary.to_dict(), indent=2), encoding="utf-8")

        # (5) SQLite always
        log_analysis(
            analysis_id=aid,
            source_id=source_id,
            parse_job_id=parse_report.parse_job_id,
            flows_sha256=parse_report.flows_sha256,
            status=summary.status,
            n_findings=summary.n_findings,
            config=config_payload,
            summary=summary.to_dict(),
            findings_path=str(out_dir.resolve()),
            created_at=summary.created_at,
        )
        return summary

    except Exception as exc:
        # Failure after partial write: still record error analysis (SQLite always)
        duration_ms = int((time.perf_counter() - t0) * 1000)
        err_summary = AnalysisSummary(
            analysis_id=aid,
            source_id=source_id,
            parse_job_id=parse_report.parse_job_id,
            flows_sha256=parse_report.flows_sha256,
            status="error",
            n_findings=0,
            by_detector={},
            by_severity={},
            duration_ms=duration_ms,
            warnings=warnings + [f"analysis_error: {exc}"],
            findings_path=str(out_dir.resolve()),
            config_path=str(config_path.resolve()),
            analyzer_version=__version__,
            created_at=utc_now_iso(),
        )
        try:
            (out_dir / "summary.json").write_text(
                json.dumps(err_summary.to_dict(), indent=2), encoding="utf-8"
            )
            log_analysis(
                analysis_id=aid,
                source_id=source_id,
                parse_job_id=parse_report.parse_job_id,
                flows_sha256=parse_report.flows_sha256,
                status="error",
                n_findings=0,
                config=config_payload,
                summary=err_summary.to_dict(),
                findings_path=str(out_dir.resolve()),
                created_at=err_summary.created_at,
            )
        except Exception:  # noqa: BLE001
            pass
        raise


def load_findings(analysis_id: str) -> list[Finding]:
    """Load findings preferring Parquet codec; fall back to findings.json."""
    d = _findings_dir(analysis_id)
    parquet = d / "findings.parquet"
    json_path = d / "findings.json"
    if parquet.is_file():
        import pandas as pd

        return frame_to_findings(pd.read_parquet(parquet))
    if json_path.is_file():
        data = json.loads(json_path.read_text(encoding="utf-8"))
        return findings_from_jsonable(data)
    raise FileNotFoundError(f"No findings for analysis_id={analysis_id}")


def load_analysis_summary(analysis_id: str) -> AnalysisSummary | None:
    path = _findings_dir(analysis_id) / "summary.json"
    if not path.is_file():
        return None
    return AnalysisSummary.from_dict(json.loads(path.read_text(encoding="utf-8")))


def list_analysis_summaries(source_id: str | None = None) -> list[dict[str, Any]]:
    from net_flow_analyzer.meta.db import list_analyses

    return list_analyses(source_id=source_id)
