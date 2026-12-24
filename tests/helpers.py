"""Shared test helpers."""

from __future__ import annotations

import re
import textwrap
from pathlib import Path

from mcp_hunter.loader import Project, parse_source
from mcp_hunter.models import Confidence, Finding
from mcp_hunter.scanner import scan_project

ROOT = Path(__file__).parent.parent
SAMPLES = ROOT / "samples"
HEADER = 'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("t")\n'


def expected(path: Path) -> set[tuple[str, int]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return {(m[1], n) for n, line in enumerate(lines, 1) if (m := re.search(r"# EXPECT: (\S+)", line))}


def scan_code(code: str, min_confidence: Confidence = Confidence.MEDIUM, **others: str) -> list[Finding]:
    """Scan source text. Extra modules are given by name."""
    modules = [parse_source(HEADER + textwrap.dedent(code), "server.py", ("server",))]
    modules += [parse_source(textwrap.dedent(t), f"{n}.py", (n,)) for n, t in others.items()]
    project = Project(ROOT, modules, [])
    project.index()
    return scan_project(project, min_confidence).findings


def ids(findings: list[Finding]) -> list[str]:
    return [f.rule.id for f in findings]
