"""Detectors. Each module looks for one weakness."""

from mcp_hunter.detectors import command_injection

CALL_DETECTORS = (command_injection.inspect,)
TEXT_DETECTORS = ()
