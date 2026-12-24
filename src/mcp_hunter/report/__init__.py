"""Reports. Every format gets the same findings and always shows what was not analysed."""

from mcp_hunter.report.json_report import render as render_json
from mcp_hunter.report.markdown import render as render_markdown
from mcp_hunter.report.sarif import render as render_sarif

FORMATS = {"md": render_markdown, "json": render_json, "sarif": render_sarif}
