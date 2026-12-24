"""Rule catalogue. Descriptions here end up in every report format."""

from __future__ import annotations

from mcp_hunter.models import Rule

MCP05 = "MCP05:2025 Command Injection & Execution"
MCP03 = "MCP03:2025 Tool Poisoning"

SHELL = Rule(
    "MCPH-CMD-001",
    "Tool argument reaches a shell command",
    "CWE-78",
    MCP05,
    "Pass a list of arguments without a shell, and validate each value against an allowlist.",
)
OPTION = Rule(
    "MCPH-CMD-002",
    "Tool argument can be read as a command-line option",
    "CWE-88",
    MCP05,
    "Reject values that start with '-', or put '--' before them if the program supports it.",
)
CODE = Rule(
    "MCPH-CMD-003",
    "Tool argument is evaluated as Python code",
    "CWE-95",
    MCP05,
    "Do not evaluate input. Use ast.literal_eval for data, or a purpose-built parser.",
)
PATH = Rule(
    "MCPH-PATH-001",
    "Tool argument controls a filesystem path",
    "CWE-22",
    None,
    "Resolve the full path with Path.resolve(), then require is_relative_to(base) before using it.",
)
HIDDEN = Rule(
    "MCPH-POI-001",
    "Hidden or deceptive characters in tool text",
    "CWE-1007",
    MCP03,
    "Remove invisible, direction-changing and look-alike characters from text sent to the model.",
)
INSTRUCTION = Rule(
    "MCPH-POI-002",
    "Manipulative instructions in tool text",
    "CWE-1427",
    MCP03,
    "Describe only what the tool does. Remove orders about secrecy, other tools or unrelated data.",
)
ENCODED = Rule(
    "MCPH-POI-003",
    "Encoded content in tool text",
    "CWE-1427",
    MCP03,
    "Replace encoded content with readable text, or remove it.",
)

ALL_RULES = (SHELL, OPTION, CODE, PATH, HIDDEN, INSTRUCTION, ENCODED)
