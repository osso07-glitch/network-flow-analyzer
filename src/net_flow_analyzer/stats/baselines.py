"""Leave-one-out and MAD baseline helpers (non-circular rate stats)."""

from __future__ import annotations

import math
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

    Non-finite peers (NaN/Inf) are dropped before the baseline, matching MAD/IQR.
    Returns None if fewer than 7 finite remaining points (design: |X_-i| < 7).
    """
    arr = np.asarray(values, dtype=float)
    if index < 0 or index >= len(arr):
        raise IndexError("index out of range")
    others = np.delete(arr, index)
    others = others[np.isfinite(others)]
    if len(others) < 7:
        return None
    mu = float(np.mean(others))
    sigma = float(np.std(others, ddof=1))
    if not (math.isfinite(mu) and math.isfinite(sigma)):
        return None
    return mu, sigma


def mad_stats(values: Sequence[float]) -> tuple[float, float]:
    """Return (median, MAD) where MAD = median(|x - median|).

    Non-finite values are ignored. Empty / all-non-finite → (0.0, 0.0).
    """
    arr = np.asarray(values, dtype=float)
    if len(arr) == 0:
        return 0.0, 0.0
    finite = arr[np.isfinite(arr)]
    if len(finite) == 0:
        return 0.0, 0.0
    med = float(np.median(finite))
    mad = float(np.median(np.abs(finite - med)))
    return med, mad


def z_score(x: float, mean: float, std: float, *, eps: float = 1e-9) -> float | None:
    if not (math.isfinite(x) and math.isfinite(mean) and math.isfinite(std)):
        return None
    if std < eps:
        return None
    z = (x - mean) / std
    return z if math.isfinite(z) else None


def robust_z_score(x: float, median: float, mad: float, *, eps: float = 1e-9) -> float | None:
    """0.6745 * (x - median) / MAD."""
    if not (math.isfinite(x) and math.isfinite(median) and math.isfinite(mad)):
        return None
    if mad < eps:
        return None
    z = 0.6745 * (x - median) / mad
    return z if math.isfinite(z) else None


def leave_one_out_scores(values: Sequence[float]) -> list[tuple[float, float, float] | None]:
    """Per-index (mu, sigma, z) using leave-one-out; None when skipped."""
    out: list[tuple[float, float, float] | None] = []
    arr = list(map(float, values))
    for i, x in enumerate(arr):
        if not math.isfinite(x):
            out.append(None)
            continue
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
