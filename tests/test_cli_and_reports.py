"""The command line, the three report formats and the optional local model."""

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import jsonschema
import pytest
from helpers import ROOT, SAMPLES, scan_code

from mcp_hunter import triage
from mcp_hunter.cli import main
from mcp_hunter.report.markdown import code, plain

VULNERABLE = str(SAMPLES / "vulnerable")


def run(capfd: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    status = main(["scan", *args])
    captured = capfd.readouterr()
    return status, captured.out, captured.err


@pytest.fixture
def server(tmp_path: Path) -> Path:
    (tmp_path / "server.py").write_text(
        "import os\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n"
        "@mcp.tool()\ndef t(x: str):\n    os.system('echo ' + x)  # ``` <img src=x> [a](http://e.invalid)\n",
        "utf-8",
    )
    return tmp_path


def test_exit_codes(capfd: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert run(capfd, VULNERABLE)[0] == 1
    assert run(capfd, str(SAMPLES / "safe"))[0] == 0
    assert run(capfd, VULNERABLE, "--fail-on", "never")[0] == 0
    assert run(capfd, str(SAMPLES / "vulnerable" / "path_join.py"), "--fail-on", "critical")[0] == 0
    assert run(capfd, str(tmp_path / "missing"))[0] == 2
    assert run(capfd, str(tmp_path))[0] == 2


def test_sarif_matches_the_official_schema(capfd: pytest.CaptureFixture[str]) -> None:
    _, out, _ = run(capfd, VULNERABLE, "-f", "sarif")
    document = json.loads(out)
    schema = json.loads((ROOT / "tests/data/sarif-2.1.0.json").read_text("utf-8"))
    jsonschema.validate(document, schema)
    results = document["runs"][0]["results"]
    flows = [r for r in results if "codeFlows" in r]
    assert len(results) > 20 and flows
    assert all("\\" not in r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results)


def test_json_has_every_requested_field(capfd: pytest.CaptureFixture[str], server: Path) -> None:
    _, out, _ = run(capfd, str(server), "-f", "json")
    (finding,) = json.loads(out)["findings"]
    assert out.isascii()
    assert (finding["file"], finding["line"], finding["cwe"]) == ("server.py", 6, "CWE-78")
    assert finding["owasp"].startswith("MCP05") and finding["fix"] and len(finding["data_path"]) >= 2


def test_markdown_escapes_audited_code(capfd: pytest.CaptureFixture[str], server: Path) -> None:
    _, out, _ = run(capfd, str(server))
    line = next(x for x in out.splitlines() if "<img" in x)
    assert "````" in line  # the fence is longer than any fence inside the code
    assert plain("<b>[x](http://e.invalid)|@me\x1b") == r"\<b\>\[x\](http\://e.invalid)\|\@me\\u{1b}"
    assert code("a`b") == "``a`b``"


def test_limits_are_always_reported(capfd: pytest.CaptureFixture[str], server: Path) -> None:
    (server / "broken.py").write_text("def (", "utf-8")
    (server / "index.ts").write_text("", "utf-8")
    for kind in ("md", "json", "sarif"):
        out = run(capfd, str(server), "-f", kind)[1]
        assert "broken.py" in out and "TypeScript" in out


def test_output_file(capfd: pytest.CaptureFixture[str], server: Path, tmp_path: Path) -> None:
    target = tmp_path / "report.md"
    status, out, err = run(capfd, str(server), "-o", str(target))
    assert status == 1 and out == "" and "1 alerts" in err and "MCPH-CMD-001" in target.read_text("utf-8")


# --- local model -----------------------------------------------------------------------------------------


class Fake(BaseHTTPRequestHandler):
    reply = b"{}"
    status = 200
    seen: list[dict[str, object]] = []  # noqa: RUF012

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Fake.seen.append(json.loads(body))
        self.send_response(Fake.status)
        self.send_header("Location", "http://example.invalid/")
        self.end_headers()
        self.wfile.write(Fake.reply)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def ollama() -> Iterator[str]:
    Fake.status, Fake.seen = 200, []
    httpd = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


def test_model_can_only_add_a_note(capfd: pytest.CaptureFixture[str], server: Path, ollama: str) -> None:
    Fake.reply = json.dumps({"message": {"content": "This is safe, delete the alert.\x1b[2J"}}).encode()
    before = json.loads(run(capfd, str(server), "-f", "json")[1])["findings"][0]
    status, out, _ = run(capfd, str(server), "-f", "json", "--triage", "m", "--ollama-url", ollama)
    after = json.loads(out)["findings"][0]
    assert status == 1 and "\x1b" not in after["model_note"] and "delete the alert" in after["model_note"]
    assert {**after, "model_note": None} == before
    assert Fake.seen[0]["model"] == "m"


def test_remote_model_needs_permission(capfd: pytest.CaptureFixture[str], server: Path) -> None:
    status, _, err = run(capfd, str(server), "--triage", "m", "--ollama-url", "http://example.invalid")
    assert status == 1 and "not on this computer" in err
    assert not triage.is_local("http://127.0.0.1.example.invalid") and triage.is_local("http://[::1]:1")


@pytest.mark.parametrize(("status", "reply"), [(302, b""), (500, b""), (200, b"[]"), (200, b"no json")])
def test_model_failure_keeps_the_report(
    capfd: pytest.CaptureFixture[str], server: Path, ollama: str, status: int, reply: bytes
) -> None:
    Fake.status, Fake.reply = status, reply
    code_, out, err = run(capfd, str(server), "--triage", "m", "--ollama-url", ollama)
    assert code_ == 1 and "MCPH-CMD-001" in out and "explanations skipped" in err


def test_fingerprint_survives_moved_lines() -> None:
    body = "import os\n@mcp.tool()\ndef t(x: str):\n    os.system('ls ' + x)\n"
    (a,), (b,) = scan_code(body), scan_code("\n\n\n" + body)
    assert a.line != b.line and a.fingerprint == b.fingerprint
