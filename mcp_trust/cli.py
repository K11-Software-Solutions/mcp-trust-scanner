"""Command line: mcp-trust scan [PATHS...]"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .loader import discover, load_config_file, load_tools_file
from .report import ScanResult, to_badge, to_markdown, to_sarif
from .rules import RULES, WEIGHTS, run_checks


def scan(paths: list[str], tool_files: list[str] | None = None, ignore: list[str] | None = None) -> ScanResult:
    files = discover(paths)
    servers = [s for f in files for s in load_config_file(f)]
    tools = [t for f in (tool_files or []) for t in load_tools_file(f)]
    findings = [f for f in run_checks(servers, tools) if f.rule not in set(ignore or [])]
    return ScanResult(servers=servers, tools=tools, findings=findings,
                      files=[str(f) for f in files] + list(tool_files or []))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mcp-trust", description="Trust score for MCP server configurations.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan MCP config files or folders")
    s.add_argument("paths", nargs="*", default=["."], help="files or folders (default: current folder)")
    s.add_argument("--tools", action="append", metavar="FILE",
                   help="saved tools/list JSON to check descriptions and schemas (repeatable)")
    s.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    s.add_argument("--output", "-o", help="write to this file instead of stdout")
    s.add_argument("--badge", help="also write an SVG badge to this path")
    s.add_argument("--fail-under", type=int, default=0, help="exit 1 when the score is below this")
    s.add_argument("--fail-on", choices=list(WEIGHTS) + ["none"], default="none",
                   help="exit 1 when any finding is at this severity or worse")
    s.add_argument("--ignore", action="append", metavar="RULE", help="skip a rule id, e.g. MCP003")

    sub.add_parser("rules", help="list the checks")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        for rid, (sev, title, fix) in RULES.items():
            print(f"{rid}  {sev:<8}  {title}\n          fix: {fix}")
        return 0
    try:
        result = scan(args.paths, args.tools, args.ignore)
    except (ValueError, OSError) as exc:
        print(f"mcp-trust: error: {exc}", file=sys.stderr)
        return 2
    if not result.servers and not result.tools:
        print("mcp-trust: no MCP servers found in " + ", ".join(args.paths), file=sys.stderr)

    if args.format == "json":
        text = json.dumps(result.to_dict(), indent=2)
    elif args.format == "sarif":
        text = json.dumps(to_sarif(result, Path.cwd()), indent=2)
    else:
        text = to_markdown(result)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"MCP trust score {result.score}/100 (grade {result.grade}); wrote {args.output}")
    else:
        print(text)
    if args.badge:
        Path(args.badge).write_text(to_badge(result), encoding="utf-8")

    if result.score < args.fail_under:
        return 1
    if args.fail_on != "none":
        order = list(WEIGHTS)
        limit = order.index(args.fail_on)
        if any(order.index(f.severity) <= limit for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
