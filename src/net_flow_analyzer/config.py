"""Runtime paths and app settings. No Streamlit imports here."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

# Project root: .../network-flow-analyzer (parent of src/)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env", override=False)


def _env_path(name: str, default: Path) -> Path:
    raw = os.environ.get(name)
    return Path(raw).expanduser().resolve() if raw else default.resolve()


DATA_DIR = _env_path("NET_FLOW_DATA_DIR", PROJECT_ROOT / "data")
META_DIR = _env_path("NET_FLOW_META_DIR", PROJECT_ROOT / "meta")

RAW_DIR = DATA_DIR / "raw"
FLOWS_DIR = DATA_DIR / "flows"
BASELINES_DIR = DATA_DIR / "baselines"
FINDINGS_DIR = DATA_DIR / "findings"
UPLOADS_DIR = DATA_DIR / "_uploads"  # locked (K15)
SAMPLES_DIR = DATA_DIR / "samples"
DB_PATH = META_DIR / "app.db"

MAX_UPLOAD_MB = float(os.environ.get("NET_FLOW_MAX_UPLOAD_MB", "250"))
COMFORT_FLOWS = int(os.environ.get("NET_FLOW_COMFORT_FLOWS", "500000"))
PREVIEW_ROWS = int(os.environ.get("NET_FLOW_PREVIEW_ROWS", "5000"))
LARGE_FILE_MB = float(os.environ.get("NET_FLOW_LARGE_FILE_MB", "50"))
VERY_LARGE_FILE_MB = float(os.environ.get("NET_FLOW_VERY_LARGE_FILE_MB", "200"))

# Streamlit / server
APP_HOST = os.environ.get("NET_FLOW_HOST", "127.0.0.1")
APP_PORT = int(os.environ.get("NET_FLOW_PORT", "8504"))


def ensure_runtime_dirs() -> None:
    """Create data and meta directories if missing; init SQLite schema when possible."""
    for path in (
        RAW_DIR,
        FLOWS_DIR,
        BASELINES_DIR,
        FINDINGS_DIR,
        UPLOADS_DIR,
        SAMPLES_DIR,
        META_DIR,
    ):
        path.mkdir(parents=True, exist_ok=True)
    try:
        from net_flow_analyzer.meta.db import init_db

        init_db()
    except Exception:  # noqa: BLE001 — keep UI boot resilient
        pass
