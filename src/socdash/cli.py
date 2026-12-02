"""Command line interface.

Exit codes:
  0  success
  1  completed but found nothing to report
  2  usage error or unreadable input
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from socdash import __version__
from socdash.demo import seed_store
from socdash.metrics import compute_metrics
from socdash.normalize import NormalisationError, load_events
from socdash.pipeline import ingest
from socdash.server import create_server
from socdash.store import Store

DEFAULT_DB = "soc.db"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="socdash",
        description="AI-assisted security operations dashboard.",
    )
    parser.add_argument("--version", action="version", version=f"socdash {__version__}")
    parser.add_argument("--db", default=DEFAULT_DB, help=f"database path (default: {DEFAULT_DB})")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="start the dashboard and API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--verbose", action="store_true", help="log every request")

    ingest_cmd = sub.add_parser("ingest", help="ingest alerts from a JSON or JSONL file")
    ingest_cmd.add_argument("path")
    ingest_cmd.add_argument("--window", type=float, default=3600.0, help="correlation window (s)")

    sub.add_parser("seed", help="load demo data so the dashboard is not empty")

    stats = sub.add_parser("stats", help="print metrics as JSON")
    stats.add_argument("--format", choices=["json", "text"], default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    store = Store(args.db)

    try:
        if args.command == "serve":
            return _serve(args, store)
        if args.command == "ingest":
            return _ingest(args, store)
        if args.command == "seed":
            result = seed_store(store)
            print(
                f"seeded {result.events} events into {result.incidents} incidents "
                f"({args.db})"
            )
            return 0
        if args.command == "stats":
            return _stats(args, store)
    finally:
        if args.command != "serve":
            store.close()

    return 2


def _serve(args, store: Store) -> int:  # noqa: ANN001
    server = create_server(store, args.host, args.port, quiet=not args.verbose)
    host, port = server.server_address[:2]
    print(f"SOC dashboard on http://{host}:{port}/  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
        store.close()
    return 0


def _ingest(args, store: Store) -> int:  # noqa: ANN001
    path = Path(args.path)
    if not path.exists():
        print(f"no such file: {path}", file=sys.stderr)
        return 2

    try:
        events = load_events(path)
    except (NormalisationError, json.JSONDecodeError) as exc:
        print(f"cannot parse {path}: {exc}", file=sys.stderr)
        return 2

    if not events:
        print("no events found", file=sys.stderr)
        return 1

    result = ingest(store, events, window_seconds=args.window)
    print(f"ingested {result.events} events into {result.incidents} incidents")
    return 0


def _stats(args, store: Store) -> int:  # noqa: ANN001
    metrics = compute_metrics(store)
    if args.format == "json":
        print(json.dumps(metrics, indent=2))
        return 0

    print(f"events        : {metrics['events']}")
    print(f"incidents     : {metrics['incidents']}  (open: {metrics['open_incidents']})")
    print(f"critical+high : {metrics['critical_and_high']}")
    print(f"open risk     : {metrics['open_risk']}")
    print(f"mttd          : {metrics['mttd_seconds']}s")
    print(f"mttr          : {metrics['mttr_seconds']}s")
    if metrics["top_techniques"]:
        print("top techniques:")
        for technique in metrics["top_techniques"]:
            print(f"  {technique['id']:<12} {technique['name']:<40} {technique['count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
