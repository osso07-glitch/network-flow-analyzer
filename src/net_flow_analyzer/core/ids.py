"""ID helpers for sources, ingests, analyses, flows, and findings."""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from pathlib import Path


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def short_id() -> str:
    return uuid.uuid4().hex[:8]


def slugify_filename(name: str) -> str:
    stem = Path(name).stem
    slug = re.sub(r"[^\w\-]+", "_", stem, flags=re.UNICODE).strip("_").lower()
    return slug or "source"


def make_source_id(original_name: str) -> str:
    return f"{slugify_filename(original_name)}_{short_id()}"


def make_ingest_id() -> str:
    return f"ingest_{utc_stamp()}_{short_id()}"


def make_parse_job_id() -> str:
    return f"parse_{utc_stamp()}_{short_id()}"


def make_analysis_id() -> str:
    return f"analysis_{utc_stamp()}_{short_id()}"


def make_finding_id() -> str:
    """8 hex chars; unique within an analysis (caller may prefix if needed)."""
    return short_id()


def make_flow_id(source_id: str, line_no: int) -> str:
    """v0.1: always ``{source_id}:{line_no}`` (line_no required for file parsers)."""
    return f"{source_id}:{line_no}"
