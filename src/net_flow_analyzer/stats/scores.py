"""Bucket scoring: z-score and IQR flags."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Sequence

import numpy as np
import pandas as pd

from net_flow_analyzer.stats.baselines import (
    leave_one_out_mean_std,
    mad_stats,
    robust_z_score,
    z_score,
)


@dataclass
class BucketFlag:
    bucket_start: Any
    count: int
    score: float  # z or distance past fence
    mean: float | None = None
    std: float | None = None
    median: float | None = None
    mad: float | None = None
    fence: float | None = None
    baseline_mode: str = "leave_one_out"
    method: str = "zscore"
    evidence: dict[str, Any] | None = None


def iqr_fence(values: Sequence[float], *, k: float = 1.5) -> tuple[float, float, float, float]:
    """Return Q1, Q3, IQR, upper fence Q3 + k*IQR (finite values only)."""
    arr = np.asarray(values, dtype=float)
    finite = arr[np.isfinite(arr)]
    if len(finite) == 0:
        return float("nan"), float("nan"), float("nan"), float("nan")
    q1 = float(np.percentile(finite, 25))
    q3 = float(np.percentile(finite, 75))
    iqr = q3 - q1
    return q1, q3, iqr, q3 + k * iqr


def flag_zscore_buckets(
    counts: pd.Series,
    *,
    z_threshold: float = 3.0,
    min_bucket_count: int = 5,
    baseline_mode: str = "leave_one_out",
    min_other_buckets: int = 7,
) -> list[BucketFlag]:
    """Flag observed buckets with leave-one-out or MAD robust z-score.

    ``counts`` index = bucket start, values = rates/counts (observed only).
    Spike bucket is excluded from its own baseline (non-circular).
    Non-finite candidate values (NaN/Inf) are skipped.
    """
    if counts is None or len(counts) == 0:
        return []
    values = [float(v) for v in counts.tolist()]
    index = list(counts.index)
    flags: list[BucketFlag] = []

    if baseline_mode == "mad":
        med, mad = mad_stats(values)
        if not (math.isfinite(med) and math.isfinite(mad)):
            return []
        for i, (bstart, x) in enumerate(zip(index, values)):
            if not math.isfinite(x) or x < min_bucket_count:
                continue
            rz = robust_z_score(x, med, mad)
            if rz is None or rz < z_threshold:
                continue
            flags.append(
                BucketFlag(
                    bucket_start=bstart,
                    count=int(x),
                    score=float(rz),
                    median=med,
                    mad=mad,
                    baseline_mode="mad",
                    method="zscore",
                    evidence={
                        "formula": "0.6745*(x-median)/MAD",
                        "baseline_mode": "mad",
                        "median": med,
                        "mad": mad,
                        "count": int(x),
                        "z": float(rz),
                        "bucket_start": str(bstart),
                    },
                )
            )
        return flags

    # default: leave_one_out
    for i, (bstart, x) in enumerate(zip(index, values)):
        if not math.isfinite(x) or x < min_bucket_count:
            continue
        ms = leave_one_out_mean_std(values, i)
        if ms is None:
            continue
        mu, sigma = ms
        if not (math.isfinite(mu) and math.isfinite(sigma)):
            continue
        if len(values) - 1 < min_other_buckets:
            continue
        z = z_score(x, mu, sigma)
        if z is None or z < z_threshold:
            continue
        flags.append(
            BucketFlag(
                bucket_start=bstart,
                count=int(x),
                score=float(z),
                mean=mu,
                std=sigma,
                baseline_mode="leave_one_out",
                method="zscore",
                evidence={
                    "formula": "(x - mean_-i) / std_-i",
                    "baseline_mode": "leave_one_out",
                    "mean": mu,
                    "std": sigma,
                    "count": int(x),
                    "z": float(z),
                    "bucket_start": str(bstart),
                },
            )
        )
    return flags


def flag_iqr(
    counts: pd.Series,
    *,
    k: float = 1.5,
    min_bucket_count: int = 5,
) -> list[BucketFlag]:
    """Flag buckets above leave-one-out IQR fence (exclude candidate).

    Non-finite candidate values are skipped; fence uses finite others only.
    """
    if counts is None or len(counts) < 8:
        return []
    values = [float(v) for v in counts.tolist()]
    index = list(counts.index)
    flags: list[BucketFlag] = []
    for i, (bstart, x) in enumerate(zip(index, values)):
        if not math.isfinite(x) or x < min_bucket_count:
            continue
        others = values[:i] + values[i + 1 :]
        finite_others = [v for v in others if math.isfinite(v)]
        if len(finite_others) < 7:
            continue
        q1, q3, iqr, fence = iqr_fence(finite_others, k=k)
        if not math.isfinite(fence) or x <= fence:
            continue
        flags.append(
            BucketFlag(
                bucket_start=bstart,
                count=int(x),
                score=float(x - fence),
                fence=fence,
                method="iqr",
                baseline_mode="leave_one_out",
                evidence={
                    "formula": f"count > Q3 + {k}*IQR (leave-one-out)",
                    "q1": q1,
                    "q3": q3,
                    "iqr": iqr,
                    "fence": fence,
                    "count": int(x),
                    "bucket_start": str(bstart),
                },
            )
        )
    return flags
