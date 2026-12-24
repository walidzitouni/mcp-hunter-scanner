"""Detectors. Each module looks for one weakness."""

from mcp_hunter.detectors import command_injection, path_traversal

CALL_DETECTORS = (command_injection.inspect, path_traversal.inspect)
TEXT_DETECTORS = ()
