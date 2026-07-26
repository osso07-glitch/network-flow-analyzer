"""CLI — UI launcher (headless parse/detect/report land in later PRs)."""

from __future__ import annotations

import argparse
import subprocess
import sys

from net_flow_analyzer import __version__
from net_flow_analyzer.config import APP_HOST, APP_PORT, PROJECT_ROOT, ensure_runtime_dirs

_EPILOG = """
examples:
  net-flow-analyzer ui
  python -m net_flow_analyzer ui

security:
  Binds to 127.0.0.1 by default. No authentication. Treat flow data as sensitive.
  See README.md and docs/design.md.
"""


def _cmd_ui(_: argparse.Namespace) -> int:
    ensure_runtime_dirs()
    home = PROJECT_ROOT / "app" / "Home.py"
    if not home.is_file():
        print(f"Streamlit entry not found: {home}", file=sys.stderr)
        return 1
    print(f"Network Flow Analyzer v{__version__}")
    print(f"Starting UI at http://{APP_HOST}:{APP_PORT}")
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(home),
        "--server.address",
        APP_HOST,
        "--server.port",
        str(APP_PORT),
        "--browser.gatherUsageStats",
        "false",
    ]
    return subprocess.call(cmd)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="net-flow-analyzer",
        description="Network Flow Analyzer — local Zeek/CSV flow anomaly detection (v0.1)",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    ui = sub.add_parser("ui", help="Launch Streamlit UI (default if no command)")
    ui.set_defaults(func=_cmd_ui)

    return p


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        raise SystemExit(_cmd_ui(args))
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()
