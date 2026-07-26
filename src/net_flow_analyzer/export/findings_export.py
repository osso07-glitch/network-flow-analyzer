"""Export findings to JSON / CSV / Parquet paths."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from net_flow_analyzer.config import FINDINGS_DIR
from net_flow_analyzer.core.codecs import findings_to_frame, findings_to_jsonable
from net_flow_analyzer.services.detect_service import load_findings

ExportFmt = Literal["json", "csv", "parquet"]


def export_findings(
    analysis_id: str,
    fmt: ExportFmt = "json",
    *,
    out_path: Path | str | None = None,
) -> Path:
    """Write findings for an analysis in the requested format. Returns output path."""
    findings = load_findings(analysis_id)
    base = FINDINGS_DIR / analysis_id
    base.mkdir(parents=True, exist_ok=True)

    if out_path is None:
        suffix = {"json": ".json", "csv": ".csv", "parquet": ".parquet"}[fmt]
        out = base / f"export_findings{suffix}"
    else:
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)

    if fmt == "json":
        out.write_text(
            json.dumps(findings_to_jsonable(findings), indent=2, default=str),
            encoding="utf-8",
        )
    elif fmt == "csv":
        df = findings_to_frame(findings)
        df.to_csv(out, index=False)
    elif fmt == "parquet":
        df = findings_to_frame(findings)
        df.to_parquet(out, index=False)
    else:
        raise ValueError(f"unsupported format: {fmt}")
    return out
