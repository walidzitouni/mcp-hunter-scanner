"""Every marked line in samples/vulnerable must be reported, and samples/safe must be silent."""

from pathlib import Path

import pytest
from helpers import SAMPLES, expected

from mcp_hunter.scanner import scan


@pytest.mark.parametrize("path", sorted((SAMPLES / "vulnerable").glob("*.py")), ids=lambda p: p.stem)
def test_vulnerable_sample(path: Path) -> None:
    wanted = expected(path)
    assert wanted, "sample has no EXPECT marker"
    findings = scan(path).findings
    # Text inside a docstring cannot carry a marker, so the line of the tool is accepted as well.
    found = {(f.rule.id, f.line) for f in findings}
    alternatives = found | {(f.rule.id, f.entry_line) for f in findings if "POI" in f.rule.id}
    assert wanted <= alternatives
    assert {rule for rule, _ in found} == {rule for rule, _ in wanted}
    assert len(found) == len(wanted)


@pytest.mark.parametrize("path", sorted((SAMPLES / "safe").glob("*.py")), ids=lambda p: p.stem)
def test_safe_sample(path: Path) -> None:
    assert [(f.rule.id, f.line, f.guard_detail) for f in scan(path).findings] == []
