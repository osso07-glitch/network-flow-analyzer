"""Smoke tests for PR1 config and package layout."""

from net_flow_analyzer import __version__
from net_flow_analyzer.config import (
    APP_PORT,
    PROJECT_ROOT,
    UPLOADS_DIR,
    ensure_runtime_dirs,
)


def test_version():
    assert __version__ == "0.1.0"


def test_project_root_looks_right():
    assert (PROJECT_ROOT / "pyproject.toml").is_file()
    assert (PROJECT_ROOT / "app" / "Home.py").is_file()
    assert (PROJECT_ROOT / "docs" / "design.md").is_file()
    assert (PROJECT_ROOT / "app" / "pages" / "1_Import.py").is_file()


def test_default_port_is_8504():
    assert APP_PORT == 8504


def test_uploads_dir_is_underscore_uploads():
    assert UPLOADS_DIR.name == "_uploads"


def test_ensure_runtime_dirs():
    ensure_runtime_dirs()
    from net_flow_analyzer.config import (
        BASELINES_DIR,
        FINDINGS_DIR,
        FLOWS_DIR,
        META_DIR,
        RAW_DIR,
        SAMPLES_DIR,
        UPLOADS_DIR as uploads,
    )

    for path in (
        RAW_DIR,
        FLOWS_DIR,
        BASELINES_DIR,
        FINDINGS_DIR,
        uploads,
        SAMPLES_DIR,
        META_DIR,
    ):
        assert path.is_dir()
