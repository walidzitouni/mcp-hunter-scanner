"""Detectors. Each module looks for one weakness."""

from mcp_hunter.detectors import command_injection, path_traversal, tool_poisoning

CALL_DETECTORS = (command_injection.inspect, path_traversal.inspect)
"""Look at one call at a time while the engine follows a parameter."""
TEXT_DETECTORS = (tool_poisoning.inspect,)
"""Look at text sent to the model."""
