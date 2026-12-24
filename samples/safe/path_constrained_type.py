from enum import Enum
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


class Section(Enum):
    HOME = "home"
    WORK = "work"


@mcp.tool()
def read_section(
    section: Section,
    kind: Literal["draft", "final"],
    slug: Annotated[str, Field(pattern=r"^[a-z0-9_]+$")],
) -> str:
    """Read a section. The SDK rejects any other value before this code runs."""
    return Path(f"/srv/notes/{section.value}/{kind}/{slug}.md").read_text()
