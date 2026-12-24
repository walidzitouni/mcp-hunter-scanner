"""Command line.

Exit codes: 0 no alert at or above --fail-on, 1 at least one, 2 the scan could not run.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from mcp_hunter import __version__
from mcp_hunter.models import Confidence, Severity
from mcp_hunter.report import FORMATS
from mcp_hunter.scanner import scan
from mcp_hunter.triage import DEFAULT_URL, TriageError, explain


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-hunter", description="Audit the source code of Python MCP servers. Nothing is executed."
    )
    parser.add_argument("--version", action="version", version=f"mcp-hunter {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    sub = commands.add_parser("scan", help="scan a local folder or file")
    sub.add_argument("path", type=Path)
    sub.add_argument("-f", "--format", choices=sorted(FORMATS), default="md")
    sub.add_argument("-o", "--output", type=Path, help="write the report to a file")
    sub.add_argument(
        "--min-confidence", choices=[c.name.lower() for c in Confidence], default="medium", metavar="LEVEL"
    )
    sub.add_argument(
        "--fail-on",
        choices=[*(s.name.lower() for s in Severity), "never"],
        default="low",
        metavar="SEVERITY",
        help="lowest severity that gives exit code 1 (default: low, meaning any alert)",
    )
    sub.add_argument("--include-tests", action="store_true", help="also scan test folders")
    local = sub.add_argument_group("optional explanations from a local model")
    local.add_argument("--triage", metavar="MODEL", help="ask this Ollama model to explain each alert")
    local.add_argument("--ollama-url", default=DEFAULT_URL)
    local.add_argument(
        "--allow-remote-model",
        action="store_true",
        help="let --ollama-url point to another computer. Code excerpts will be sent there",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    options = _parser().parse_args(argv)
    if not options.path.exists():
        print(f"mcp-hunter: {options.path} does not exist", file=sys.stderr)
        return 2
    result = scan(options.path, Confidence[options.min_confidence.upper()], options.include_tests)
    if options.triage:
        try:
            explain(result.findings, options.triage, options.ollama_url, options.allow_remote_model)
        except TriageError as error:
            print(f"mcp-hunter: explanations skipped, {error}", file=sys.stderr)
    report = FORMATS[options.format](result)
    if options.output:
        try:
            options.output.write_text(report, encoding="utf-8", newline="\n")
        except OSError as error:
            print(f"mcp-hunter: cannot write the report ({error.strerror})", file=sys.stderr)
            return 2
        print(f"{len(result.findings)} alerts written to {options.output}", file=sys.stderr)
    else:
        sys.stdout.buffer.write(report.encode("utf-8"))
        sys.stdout.flush()
    if not result.files_scanned:
        print("mcp-hunter: no Python file could be analysed", file=sys.stderr)
        return 2
    if options.fail_on == "never":
        return 0
    limit = Severity[options.fail_on.upper()]
    return int(any(f.severity >= limit for f in result.findings))
