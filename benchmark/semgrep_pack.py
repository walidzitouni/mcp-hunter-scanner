"""Keep only the rules of Semgrep's p/python pack that cover our weaknesses.

Usage: python benchmark/semgrep_pack.py <file from https://semgrep.dev/c/p/python> <output.json>
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

WANTED = re.compile(r"CWE-(22|23|73|78|88|94|95)\b")


def relevant(rule: dict[str, Any]) -> bool:
    cwe = rule.get("metadata", {}).get("cwe", [])
    return any(WANTED.match(x) for x in ([cwe] if isinstance(cwe, str) else cwe))


rules = json.loads(Path(sys.argv[1]).read_text("utf-8"))["rules"]
kept = [r for r in rules if relevant(r)]
Path(sys.argv[2]).write_text(json.dumps({"rules": kept}), "utf-8")
print(len(rules), "->", len(kept), hashlib.sha256(json.dumps(kept, sort_keys=True).encode()).hexdigest()[:16])
