"""Shared helpers for detector apply functions."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pandas as pd

from net_flow_analyzer.core.ids import make_finding_id
from net_flow_analyzer.core.models import AnalysisContext, Finding

FLOW_ID_CAP = 100

# Zeek conn_state values treated as mostly-unsuccessful for scan confidence boost.
UNSUCCESSFUL_CONN_STATES = frozenset({"S0", "REJ", "RSTO", "RSTR", "SH", "SHR"})


def ensure_timestamp_series(df: pd.DataFrame) -> pd.Series:
    return pd.to_datetime(df["timestamp"], utc=True)


def cap_flow_ids(ids: list[str], cap: int = FLOW_ID_CAP) -> list[str]:
    return list(ids)[:cap]


def conn_state_unsuccessful_frac(states: list[str] | pd.Series) -> float:
    """Fraction of rows whose conn_state is in the unsuccessful set."""
    if states is None:
        return 0.0
    if isinstance(states, pd.Series):
        vals = [str(s) for s in states.tolist() if s is not None and str(s) != ""]
    else:
        vals = [str(s) for s in states if s is not None and str(s) != ""]
    if not vals:
        return 0.0
    bad = sum(1 for s in vals if s in UNSUCCESSFUL_CONN_STATES)
    return bad / len(vals)


def make_finding(
    *,
    ctx: AnalysisContext,
    detector_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: float,
    t_start: datetime,
    t_end: datetime,
    entity_type: str,
    entity_id: str,
    metrics: dict[str, Any],
    evidence: dict[str, Any],
    flow_ids: list[str],
    flow_count: int,
    tags: list[str] | None = None,
) -> Finding:
    now = datetime.now(timezone.utc)
    t0 = t_start if t_start.tzinfo else t_start.replace(tzinfo=timezone.utc)
    t1 = t_end if t_end.tzinfo else t_end.replace(tzinfo=timezone.utc)
    return Finding(
        finding_id=make_finding_id(),
        analysis_id=ctx.analysis_id,
        source_id=ctx.source_id,
        detector_id=detector_id,
        title=title,
        description=description,
        severity=severity,
        confidence=float(confidence),
        t_start=t0,
        t_end=t1,
        entity_type=entity_type,
        entity_id=entity_id,
        metrics=metrics,
        evidence=evidence,
        flow_ids=cap_flow_ids(flow_ids),
        flow_count=int(flow_count),
        tags=list(tags or []),
        created_at=now,
    )
