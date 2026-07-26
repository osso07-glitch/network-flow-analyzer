"""Statistical helpers for rate baselines and sliding windows."""

from net_flow_analyzer.stats.baselines import (
    RateBaseline,
    leave_one_out_mean_std,
    leave_one_out_scores,
    mad_stats,
    robust_z_score,
    z_score,
)
from net_flow_analyzer.stats.scores import (
    BucketFlag,
    flag_iqr,
    flag_zscore_buckets,
    iqr_fence,
)
from net_flow_analyzer.stats.windows import (
    WindowHit,
    bucket_counts,
    floor_to_bucket,
    merge_overlapping_intervals,
    sliding_window_counts,
    utc_day_key,
)

__all__ = [
    "BucketFlag",
    "RateBaseline",
    "WindowHit",
    "bucket_counts",
    "flag_iqr",
    "flag_zscore_buckets",
    "floor_to_bucket",
    "iqr_fence",
    "leave_one_out_mean_std",
    "leave_one_out_scores",
    "mad_stats",
    "merge_overlapping_intervals",
    "robust_z_score",
    "sliding_window_counts",
    "utc_day_key",
    "z_score",
]
