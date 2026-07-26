"""Leave-one-out and MAD baseline helpers (non-circular rate stats)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

import numpy as np


@dataclass
class RateBaseline:
    group_by: str
    bucket_minutes: int
    metric: str
    baseline_mode: str  # leave_one_out | mad
    stats: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_by": self.group_by,
            "bucket_minutes": self.bucket_minutes,
            "metric": self.metric,
            "baseline_mode": self.baseline_mode,
            "stats": self.stats,
        }


def leave_one_out_mean_std(values: Sequence[float], index: int) -> tuple[float, float] | None:
    """Mean/std of all points except ``index`` (sample std, ddof=1).

    Returns None if fewer than 7 remaining points (design: |X_-i| < 7).
    """
    arr = np.asarray(values, dtype=float)
    if index < 0 or index >= len(arr):
        raise IndexError("index out of range")
    others = np.delete(arr, index)
    if len(others) < 7:
        return None
    mu = float(np.mean(others))
    sigma = float(np.std(others, ddof=1))
    return mu, sigma


def mad_stats(values: Sequence[float]) -> tuple[float, float]:
    """Return (median, MAD) where MAD = median(|x - median|)."""
    arr = np.asarray(values, dtype=float)
    if len(arr) == 0:
        return 0.0, 0.0
    med = float(np.median(arr))
    mad = float(np.median(np.abs(arr - med)))
    return med, mad


def z_score(x: float, mean: float, std: float, *, eps: float = 1e-9) -> float | None:
    if std < eps:
        return None
    return (x - mean) / std


def robust_z_score(x: float, median: float, mad: float, *, eps: float = 1e-9) -> float | None:
    """0.6745 * (x - median) / MAD."""
    if mad < eps:
        return None
    return 0.6745 * (x - median) / mad


def leave_one_out_scores(values: Sequence[float]) -> list[tuple[float, float, float] | None]:
    """Per-index (mu, sigma, z) using leave-one-out; None when skipped."""
    out: list[tuple[float, float, float] | None] = []
    arr = list(map(float, values))
    for i, x in enumerate(arr):
        ms = leave_one_out_mean_std(arr, i)
        if ms is None:
            out.append(None)
            continue
        mu, sigma = ms
        z = z_score(x, mu, sigma)
        if z is None:
            out.append(None)
            continue
        out.append((mu, sigma, z))
    return out
