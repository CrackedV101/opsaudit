"""Command line interface.

    opsaudit scan      collect, evaluate, store, report, and exit non-zero if the
                       host breaches the configured fail threshold
    opsaudit report    render a stored scan
    opsaudit history   scan history for a host
    opsaudit diff      what changed between the last two scans
    opsaudit fleet     latest state of every host in the database
    opsaudit rules     list the control baseline
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .config import load_config
from .inventory import CollectorError, collect
from .models import AuditResult, severity_at_least
from .reports import render_html, render_json, render_markdown, render_text, summary_line
from .rules import RULES, rules_summary, run_rules
from .store import Store, diff

DEFAULT_DB = os.path.join(os.path.expanduser("~"), ".opsaudit", "opsaudit.db")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opsaudit",
        description="Dependency-free endpoint compliance auditing.",
    )
    parser.add_argument("--version", action="version", version=f"opsaudit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="audit the local host")
    scan.add_argument("-c", "--config", help="path to a JSON configuration file")
    scan.add_argument("--db", default=DEFAULT_DB, help="audit database path")
    scan.add_argument("--format", choices=("text", "json", "html", "markdown"), default="text")
    scan.add_argument("-o", "--output", help="write the report to this file")
    scan.add_argument("--no-store", action="store_true", help="skip writing to the database")
    scan.add_argument(
        "--fail-on",
        choices=("none", "info", "low", "medium", "high", "critical"),
        help="exit non-zero when a finding at or above this severity exists",
    )
    scan.add_argument("--json-summary", action="store_true", help="print a JSON summary to stdout")

    report = sub.add_parser("report", help="render a stored scan")
    report.add_argument("-c", "--config", help="path to a JSON configuration file")
    report.add_argument("--db", default=DEFAULT_DB, help="audit database path")
    report.add_argument("--host", help="host name (defaults to the latest scan)")
    report.add_argument("--format", choices=("text", "json", "html", "markdown"), default="text")
    report.add_argument("-o", "--output", help="write the report to this file")

    history = sub.add_parser("history", help="scan history for a host")
    history.add_argument("--db", default=DEFAULT_DB)
    history.add_argument("--host", help="host name (defaults to the latest scan)")
    history.add_argument("--limit", type=int, default=20)

    diff_cmd = sub.add_parser("diff", help="compare the two most recent scans")
    diff_cmd.add_argument("--db", default=DEFAULT_DB)
    diff_cmd.add_argument("--host", help="host name (defaults to the latest scan)")

    fleet = sub.add_parser("fleet", help="latest state of every audited host")
    fleet.add_argument("--db", default=DEFAULT_DB)
    fleet.add_argument("--format", choices=("text", "json", "html", "markdown"), default="text")
    fleet.add_argument("-o", "--output", help="write the report to this file")
    fleet.add_argument("-c", "--config", help="path to a JSON configuration file")

    rules_cmd = sub.add_parser("rules", help="list the control baseline")
    rules_cmd.add_argument("--format", choices=("text", "json", "markdown"), default="text")

    return parser


def _open_store(path: str) -> Store:
    try:
        return Store(path)
    except Exception as exc:
        raise SystemExit(f"cannot open audit database {path}: {exc}")


def _emit(content: str, output: Optional[str]) -> None:
    if output:
        directory = os.path.dirname(os.path.abspath(output))
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(output, "w", encoding="utf-8") as handle:
            handle.write(content)
        print(f"report written to {output}")
        return
    sys.stdout.write(content if content.endswith("\n") else content + "\n")


def _render(result: AuditResult, fmt: str, config: Dict[str, Any]) -> str:
    report_config = config.get("report") or {}
    if fmt == "json":
        return render_json(result)
    if fmt == "html":
        return render_html(
            result,
            title=report_config.get("title"),
            organisation=report_config.get("organisation", ""),
        )
    if fmt == "markdown":
        return render_markdown(result)
    return render_text(result)


def cmd_scan(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    try:
        inventory = collect()
    except CollectorError as exc:
        print(f"collection failed: {exc}", file=sys.stderr)
        return 2

    result = AuditResult(
        inventory=inventory,
        findings=run_rules(inventory, config),
        tool_version=__version__,
    )

    delta: Dict[str, List[Dict[str, str]]] = {"new": [], "resolved": [], "unchanged": []}
    if not args.no_store:
        with _open_store(args.db) as store:
            previous_scan = store.latest(hostname=inventory.hostname)
            if previous_scan is not None:
                delta = diff(previous_scan, result)
            store.record(result)

    _emit(_render(result, args.format, config), args.output)

    if args.json_summary:
        print(
            json.dumps(
                {
                    "host": result.host,
                    "worst": result.worst_severity,
                    "counts": result.counts(),
                    "new": len(delta["new"]),
                    "resolved": len(delta["resolved"]),
                },
                sort_keys=True,
            )
        )

    threshold = args.fail_on or str(config.get("fail_on") or "none")
    if threshold != "none" and result.has_at_least(threshold):
        print(
            f"FAIL: findings at or above '{threshold}' on {result.host}",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    with _open_store(args.db) as store:
        result = store.latest(hostname=args.host)
    if result is None:
        print("no scans recorded", file=sys.stderr)
        return 2
    _emit(_render(result, args.format, config), args.output)
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    with _open_store(args.db) as store:
        latest = store.latest(hostname=args.host)
        if latest is None:
            print("no scans recorded", file=sys.stderr)
            return 2
        rows = store.history(latest.host, limit=args.limit)

    if not rows:
        print("no history", file=sys.stderr)
        return 2
    print(f"Scan history for {latest.host}")
    print("-" * 62)
    print(f"{'when':<22}{'worst':<10}{'findings':>9}")
    for row in rows:
        total = sum(row["counts"].values())
        print(f"{row['scanned_at']:<22}{row['worst']:<10}{total:>9}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    with _open_store(args.db) as store:
        current = store.latest(hostname=args.host)
        if current is None:
            print("no scans recorded", file=sys.stderr)
            return 2
        previous = store.previous(current.host, store.latest_scan_id(current.host))

    if previous is None:
        print(f"{current.host}: only one scan recorded, nothing to compare")
        return 0

    changes = diff(previous, current)
    print(f"{current.host}: {previous.generated_at} -> {current.generated_at}")
    print(f"  new       : {len(changes['new'])}")
    print(f"  resolved  : {len(changes['resolved'])}")
    print(f"  unchanged : {len(changes['unchanged'])}")
    for label in ("new", "resolved"):
        for item in changes[label]:
            subject = f" [{item['subject']}]" if item.get("subject") else ""
            print(f"  {label:<9} {item['severity']:<8} {item['rule_id']}{subject}")
    return 0


def cmd_fleet(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    with _open_store(args.db) as store:
        hosts = store.hosts()
        latest = store.latest()

    if not hosts:
        print("no scans recorded", file=sys.stderr)
        return 2

    if args.format == "json":
        _emit(json.dumps({"hosts": hosts}, indent=2, sort_keys=True) + "\n", args.output)
        return 0

    if args.format in ("html", "markdown") and latest is not None:
        content = _render(latest, args.format, config)
        _emit(content, args.output)
        return 0

    print(f"{'host':<24}{'last scan':<22}{'worst':<10}{'findings':>9}")
    print("-" * 65)
    for host in hosts:
        print(
            f"{host['hostname']:<24}{host['last_scan']:<22}"
            f"{host['worst']:<10}{host['finding_count']:>9}"
        )
    print("-" * 65)
    print(f"{len(hosts)} host(s)")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    summary = rules_summary()
    if args.format == "json":
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    if args.format == "markdown":
        print("| Rule | Severity | Category | Description |")
        print("| --- | --- | --- | --- |")
        for item in summary:
            print(
                f"| `{item['rule_id']}` | {item['severity']} | "
                f"{item['category']} | {item['description']} |"
            )
        return 0
    print(f"{len(summary)} controls in the baseline")
    print("-" * 78)
    worst = 0
    for item in summary:
        worst = max(worst, len(item["rule_id"]))
    for item in summary:
        print(f"{item['rule_id']:<24}{item['severity']:<10}{item['category']:<14}{item['title']}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "scan": cmd_scan,
        "report": cmd_report,
        "history": cmd_history,
        "diff": cmd_diff,
        "fleet": cmd_fleet,
        "rules": cmd_rules,
    }
    handler = handlers.get(args.command)
    if handler is None:
        parser.error(f"unknown command {args.command}")
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
