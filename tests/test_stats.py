"""Stats: bucketing, leave-one-out z-score spike, MAD, IQR, sliding window merge."""

from datetime import datetime, timedelta, timezone

import pandas as pd
import pytest

from net_flow_analyzer.stats.baselines import leave_one_out_mean_std, mad_stats, robust_z_score
from net_flow_analyzer.stats.scores import flag_iqr, flag_zscore_buckets, iqr_fence
from net_flow_analyzer.stats.windows import (
    WindowHit,
    bucket_counts,
    floor_to_bucket,
    merge_overlapping_intervals,
    sliding_window_counts,
)


def test_floor_to_bucket_known_instant():
    ts = datetime(2026, 3, 12, 3, 14, 8, tzinfo=timezone.utc)
    b = floor_to_bucket(ts, 10)
    assert b == pd.Timestamp("2026-03-12T03:10:00Z")


def test_bucket_counts_observed_only():
    times = [
        datetime(2026, 3, 12, 3, 11, 0, tzinfo=timezone.utc),
        datetime(2026, 3, 12, 3, 12, 0, tzinfo=timezone.utc),
        datetime(2026, 3, 12, 3, 25, 0, tzinfo=timezone.utc),
    ]
    c = bucket_counts(times, minutes=10)
    assert len(c) == 2  # no zero-fill for empty middle bucket
    assert int(c.iloc[0]) == 2
    assert int(c.iloc[1]) == 1


def test_leave_one_out_spike_required():
    """Steady 1–2 then one 20× spike → ≥1 flag; spike bucket does not contaminate baseline."""
    # 10 buckets of 1–2, then 40 (~20× median)
    values = [1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 40]
    idx = pd.date_range("2026-03-12", periods=len(values), freq="10min", tz="UTC")
    counts = pd.Series(values, index=idx)
    flags = flag_zscore_buckets(
        counts,
        z_threshold=3.0,
        min_bucket_count=5,
        baseline_mode="leave_one_out",
    )
    assert len(flags) >= 1
    assert flags[0].count == 40
    assert flags[0].score >= 3.0
    assert flags[0].baseline_mode == "leave_one_out"
    assert flags[0].evidence is not None
    # Leave-one-out mean must be near baseline (not pulled by the spike)
    assert flags[0].mean is not None
    assert flags[0].mean < 5.0


def test_leave_one_out_does_not_contaminate_spike_bucket():
    """Classic 20× spike: baseline mean/std exclude the spike index."""
    values = [1.0, 2.0, 1.0, 2.0, 1.0, 2.0, 1.0, 2.0, 1.0, 2.0, 40.0]
    spike_i = len(values) - 1
    ms = leave_one_out_mean_std(values, spike_i)
    assert ms is not None
    mu, sigma = ms
    # Contaminated mean would be ~5; leave-one-out stays near 1.5
    assert mu == pytest.approx(1.5, abs=0.1)
    # Including spike would inflate std dramatically; leave-one-out stays small
    assert sigma < 1.0
    # Contaminated z would be far lower than leave-one-out z
    z_loo = (40.0 - mu) / sigma
    contaminated_mu = sum(values) / len(values)
    contaminated_std = pd.Series(values).std(ddof=1)
    z_contaminated = (40.0 - contaminated_mu) / contaminated_std
    assert z_loo > z_contaminated
    assert z_loo >= 3.0


def test_leave_one_out_insufficient_others():
    # 7 points → 6 others < 7 → skip
    assert leave_one_out_mean_std([1, 2, 3, 4, 5, 6, 100], 6) is None
    # 8 points → 7 others → ok
    assert leave_one_out_mean_std([1, 2, 3, 4, 5, 6, 7, 100], 7) is not None


def test_mad_flags_spike():
    values = [1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 40]
    idx = pd.date_range("2026-03-12", periods=len(values), freq="10min", tz="UTC")
    counts = pd.Series(values, index=idx)
    flags = flag_zscore_buckets(
        counts, z_threshold=3.0, min_bucket_count=5, baseline_mode="mad"
    )
    assert len(flags) >= 1
    med, mad = mad_stats(values)
    assert med == pytest.approx(1.5) or med in (1.0, 2.0, 1.5)
    assert robust_z_score(40, med, mad) is not None


def test_iqr_fence_and_flag():
    values = [1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 40]
    idx = pd.date_range("2026-03-12", periods=len(values), freq="10min", tz="UTC")
    counts = pd.Series(values, index=idx)
    flags = flag_iqr(counts, k=1.5, min_bucket_count=5)
    assert len(flags) >= 1
    q1, q3, iqr, fence = iqr_fence([1, 2, 1, 2, 1, 2, 1, 2, 1, 2], k=1.5)
    assert fence >= q3


def test_sliding_window_and_merge():
    """Dense flows in a short window → merge to one hit."""
    base = datetime(2026, 3, 12, 3, 0, 0, tzinfo=timezone.utc)
    events = []
    for i in range(72):
        events.append(
            {
                "timestamp": base + timedelta(seconds=i * 10),
                "flow_id": f"s:{i}",
                "dst_ip": "10.0.0.1" if i % 2 == 0 else "10.0.0.2",
            }
        )
    hits = sliding_window_counts(
        events,
        window=timedelta(minutes=5),
        min_count=10,
        secondary_key="dst_ip",
    )
    assert len(hits) > 1
    merged = merge_overlapping_intervals(hits)
    assert len(merged) == 1
    assert merged[0].peak >= 10
    assert "10.0.0.1" in merged[0].unique_secondary


def test_merge_does_not_bridge_gap():
    h1 = WindowHit(
        t_start=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc),
        t_end=datetime(2026, 1, 1, 0, 5, tzinfo=timezone.utc),
        count=10,
        peak=10,
    )
    h2 = WindowHit(
        t_start=datetime(2026, 1, 1, 0, 5, 1, tzinfo=timezone.utc),
        t_end=datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc),
        count=10,
        peak=10,
    )
    merged = merge_overlapping_intervals([h1, h2])
    assert len(merged) == 2


def test_merge_touching_ok():
    h1 = WindowHit(
        t_start=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc),
        t_end=datetime(2026, 1, 1, 0, 5, tzinfo=timezone.utc),
        count=10,
        peak=10,
    )
    h2 = WindowHit(
        t_start=datetime(2026, 1, 1, 0, 5, tzinfo=timezone.utc),
        t_end=datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc),
        count=12,
        peak=12,
    )
    merged = merge_overlapping_intervals([h1, h2])
    assert len(merged) == 1
    assert merged[0].peak == 12


def test_flag_zscore_skips_nan_and_inf_candidates():
    """Non-finite bucket values must not crash int(x); they are skipped."""
    values = [1, 2, 1, 2, 1, 2, 1, 2, float("nan"), float("inf"), 40]
    idx = pd.date_range("2026-03-12", periods=len(values), freq="10min", tz="UTC")
    counts = pd.Series(values, index=idx)
    # LOO skips candidates whose others include NaN/Inf, so spike may not flag;
    # critical: no ValueError/OverflowError on non-finite x.
    flags = flag_zscore_buckets(
        counts, z_threshold=3.0, min_bucket_count=5, baseline_mode="leave_one_out"
    )
    assert isinstance(flags, list)
    for f in flags:
        assert isinstance(f.count, int)


def test_flag_zscore_nan_elsewhere_does_not_crash_finite_spike():
    """Finite spike with a NaN elsewhere: LOO/MAD drop non-finite peers; still flag spike."""
    values = [1, 2, 1, 2, 1, 2, 1, float("nan"), 1, 2, 40]
    idx = pd.date_range("2026-03-12", periods=len(values), freq="10min", tz="UTC")
    counts = pd.Series(values, index=idx)
    # LOO ignores NaN peers; ≥7 finite others → flags the 20× spike (non-circular)
    flags = flag_zscore_buckets(
        counts, z_threshold=3.0, min_bucket_count=5, baseline_mode="leave_one_out"
    )
    assert len(flags) >= 1
    assert flags[0].count == 40
    assert flags[0].score >= 3.0
    assert flags[0].mean is not None and flags[0].mean < 5.0
    # MAD path still flags the finite spike (ignores non-finite in baseline)
    mad_flags = flag_zscore_buckets(
        counts, z_threshold=3.0, min_bucket_count=5, baseline_mode="mad"
    )
    assert len(mad_flags) >= 1
    assert mad_flags[0].count == 40


def test_leave_one_out_filters_non_finite_peers():
    """LOO baseline uses finite others only; needs |finite| >= 7."""
    # 10 finite peers + NaN excluded → 10 finite ≥ 7 → ok
    vals = [1.0, 2.0, 1.0, 2.0, 1.0, 2.0, 1.0, float("nan"), 1.0, 2.0, 40.0]
    ms = leave_one_out_mean_std(vals, len(vals) - 1)
    assert ms is not None
    mu, sigma = ms
    assert mu == pytest.approx(1.5, abs=0.2)
    assert sigma < 1.0
    # Only 6 finite peers after drop → None
    short = [1.0, 2.0, 1.0, 2.0, 1.0, 2.0, float("nan"), 40.0]
    assert leave_one_out_mean_std(short, len(short) - 1) is None


def test_flag_iqr_skips_non_finite():
    values = [1, 2, 1, 2, 1, 2, 1, 2, float("nan"), 40]
    idx = pd.date_range("2026-03-12", periods=len(values), freq="10min", tz="UTC")
    counts = pd.Series(values, index=idx)
    flags = flag_iqr(counts, k=1.5, min_bucket_count=5)
    assert isinstance(flags, list)
    for f in flags:
        assert isinstance(f.count, int)
        assert f.count == 40 or f.count >= 5


def test_z_score_rejects_non_finite_inputs():
    from net_flow_analyzer.stats.baselines import z_score

    assert z_score(float("nan"), 1.0, 1.0) is None
    assert z_score(1.0, float("nan"), 1.0) is None
    assert z_score(1.0, 1.0, float("nan")) is None
    assert z_score(float("inf"), 1.0, 1.0) is None


def test_stats_package_reexports():
    import net_flow_analyzer.stats as stats

    for name in (
        "BucketFlag",
        "WindowHit",
        "utc_day_key",
        "leave_one_out_scores",
        "RateBaseline",
        "flag_zscore_buckets",
    ):
        assert name in stats.__all__
        assert hasattr(stats, name)
