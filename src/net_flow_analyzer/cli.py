"""CLI — UI launcher and headless parse / detect / analyze (v0.1)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from net_flow_analyzer import __version__
from net_flow_analyzer.config import APP_HOST, APP_PORT, PROJECT_ROOT, ensure_runtime_dirs

_EPILOG = """
examples:
  net-flow-analyzer ui
  net-flow-analyzer parse data/samples/zeek_conn_portscan.log
  net-flow-analyzer detect --source-id <id>
  net-flow-analyzer analyze data/samples/zeek_conn_portscan.log
  net-flow-analyzer list-detectors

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


def _cmd_parse(args: argparse.Namespace) -> int:
    ensure_runtime_dirs()
    from net_flow_analyzer.services.ingest_service import assess_source_size, store_upload
    from net_flow_analyzer.services.parse_service import parse_source

    path = Path(args.path)
    if not path.is_file():
        print(f"error: file not found: {path}", file=sys.stderr)
        return 1

    size = assess_source_size(path)
    if size["level"] == "too_large" and not args.force:
        print(f"error: {size['message']} (use --force to override)", file=sys.stderr)
        return 1
    if size["level"] in ("large", "very_large") and not args.quiet:
        print(f"warning: {size['message']}", file=sys.stderr)

    info = store_upload(
        path,
        original_name=args.name or path.name,
        tz_name=args.tz,
        format=args.format,
    )
    report = parse_source(
        info.source_id,
        parser_id=args.parser,
        tz_name=args.tz,
    )
    payload = {
        "source_id": info.source_id,
        "parse_job_id": report.parse_job_id,
        "n_flows": report.n_flows,
        "n_unparsed": report.n_unparsed,
        "unparsed_rate": report.unparsed_rate,
        "parser_id": report.parser_id,
        "flows_path": report.flows_path,
        "flows_sha256": report.flows_sha256,
        "warnings": report.warnings,
    }
    if args.quiet:
        print(info.source_id)
    else:
        print(json.dumps(payload, indent=2))
    return 0


def _cmd_detect(args: argparse.Namespace) -> int:
    ensure_runtime_dirs()
    from net_flow_analyzer.core.models import AnalysisConfig
    from net_flow_analyzer.services.detect_service import run_analysis
    from net_flow_analyzer.services.parse_service import load_parse_report

    source_id = args.source_id
    if not source_id:
        print("error: --source-id is required", file=sys.stderr)
        return 1

    detector_ids: list[str] = []
    if args.detectors:
        detector_ids = [d.strip() for d in args.detectors.split(",") if d.strip()]

    config = AnalysisConfig(
        source_id=source_id,
        detector_ids=detector_ids,
        exclude_private_src=bool(args.exclude_private_src),
        exclude_private_dst=bool(args.exclude_private_dst),
        only_outbound=bool(args.only_outbound),
        min_flows_for_stats=int(args.min_flows_for_stats),
    )
    if args.config:
        data = json.loads(Path(args.config).read_text(encoding="utf-8"))
        config = AnalysisConfig.from_dict({**config.to_dict(), **data, "source_id": source_id})

    summary = run_analysis(source_id, config)

    if args.quiet:
        print(summary.analysis_id)
    else:
        parse_report = load_parse_report(source_id)
        payload = summary.to_dict()
        if parse_report is not None:
            payload.setdefault("n_flows", parse_report.n_flows)
            payload.setdefault("unparsed_rate", parse_report.unparsed_rate)
        print(json.dumps(payload, indent=2))
    return 0 if summary.status != "error" else 2


def _cmd_analyze(args: argparse.Namespace) -> int:
    """Parse then detect in one step (headless convenience)."""
    ensure_runtime_dirs()
    parse_ns = argparse.Namespace(
        path=args.path,
        name=args.name,
        tz=args.tz,
        parser=args.parser,
        format=args.format,
        force=args.force,
        quiet=True,
    )
    import io
    from contextlib import redirect_stdout

    buf = io.StringIO()
    with redirect_stdout(buf):
        code = _cmd_parse(parse_ns)
    if code != 0:
        return code
    source_id = buf.getvalue().strip()
    if not source_id:
        print("error: parse did not return source_id", file=sys.stderr)
        return 1

    detect_ns = argparse.Namespace(
        source_id=source_id,
        detectors=args.detectors,
        config=args.config,
        exclude_private_src=args.exclude_private_src,
        exclude_private_dst=args.exclude_private_dst,
        only_outbound=args.only_outbound,
        min_flows_for_stats=args.min_flows_for_stats,
        quiet=args.quiet,
    )
    if not args.quiet:
        print(json.dumps({"source_id": source_id, "phase": "parsed"}, indent=2), file=sys.stderr)
    return _cmd_detect(detect_ns)


def _cmd_list_detectors(_: argparse.Namespace) -> int:
    from net_flow_analyzer.detectors import list_detectors

    rows = []
    for d in list_detectors():
        rows.append(
            {
                "id": d.id,
                "name": d.name,
                "category": d.category,
                "default_enabled": d.default_enabled,
                "requires_min_flows": d.requires_min_flows,
                "params": [p.name for p in d.params],
            }
        )
    print(json.dumps(rows, indent=2))
    return 0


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

    parse = sub.add_parser("parse", help="Ingest + parse a flow log (headless)")
    parse.add_argument("path", help="Path to .log / .json flow file")
    parse.add_argument("--name", help="Original filename override")
    parse.add_argument("--tz", default="UTC", help="Timezone for naive timestamps")
    parse.add_argument("--parser", default=None, help="Parser id (default: auto)")
    parse.add_argument(
        "--format",
        default=None,
        help="Source format hint (zeek_conn_tsv | zeek_conn_json | csv)",
    )
    parse.add_argument("--force", action="store_true", help="Allow oversize files")
    parse.add_argument("--quiet", "-q", action="store_true", help="Print only source_id")
    parse.set_defaults(func=_cmd_parse)

    detect = sub.add_parser("detect", help="Run detectors on a parsed source")
    detect.add_argument("--source-id", required=True, help="Source id from parse")
    detect.add_argument(
        "--detectors",
        default=None,
        help="Comma-separated detector ids (default: all enabled)",
    )
    detect.add_argument("--config", default=None, help="Optional AnalysisConfig JSON")
    detect.add_argument(
        "--exclude-private-src",
        action="store_true",
        help="Drop flows where is_private_src is true",
    )
    detect.add_argument(
        "--exclude-private-dst",
        action="store_true",
        help="Drop flows where is_private_dst is true",
    )
    detect.add_argument(
        "--only-outbound",
        action="store_true",
        help="Keep only direction in {outbound, external}",
    )
    detect.add_argument(
        "--min-flows-for-stats",
        type=int,
        default=50,
        help="Service floor for statistical detectors without requires_min_flows",
    )
    detect.add_argument("--quiet", "-q", action="store_true", help="Print only analysis_id")
    detect.set_defaults(func=_cmd_detect)

    analyze = sub.add_parser("analyze", help="Parse + detect in one step")
    analyze.add_argument("path", help="Path to flow log")
    analyze.add_argument("--name", help="Original filename override")
    analyze.add_argument("--tz", default="UTC")
    analyze.add_argument("--parser", default=None)
    analyze.add_argument("--format", default=None)
    analyze.add_argument("--force", action="store_true")
    analyze.add_argument("--detectors", default=None)
    analyze.add_argument("--config", default=None)
    analyze.add_argument("--exclude-private-src", action="store_true")
    analyze.add_argument("--exclude-private-dst", action="store_true")
    analyze.add_argument("--only-outbound", action="store_true")
    analyze.add_argument("--min-flows-for-stats", type=int, default=50)
    analyze.add_argument("--quiet", "-q", action="store_true")
    analyze.set_defaults(func=_cmd_analyze)

    ld = sub.add_parser("list-detectors", help="List detector registry as JSON")
    ld.set_defaults(func=_cmd_list_detectors)

    return p


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        raise SystemExit(_cmd_ui(args))
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()
