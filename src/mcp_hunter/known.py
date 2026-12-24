"""Facts about the standard library and common packages that the engine relies on."""

from __future__ import annotations

import sys

STANDARD = sys.stdlib_module_names
SEPARATOR_NAMES = frozenset({"os.sep", "os.path.sep", "os.altsep"})
THREAD_WRAPPERS = frozenset(
    {"asyncio.to_thread", "anyio.to_thread.run_sync", "starlette.concurrency.run_in_threadpool"}
)
EXITS = frozenset({"sys.exit", "exit", "quit", "os._exit"})
PATH_CLASSES = frozenset({"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"})
PATH_TRANSFORMS = frozenset(
    f"os.path.{n}"
    for n in ("realpath", "abspath", "normpath", "basename", "dirname", "expanduser", "expandvars")
) | {"os.fspath"}
PATH_PARTS = frozenset({"name", "stem", "parent", "parts", "parents", "value"})
TEXT_CASTS = frozenset({"str", "repr", "bytes", "format"})
TEXT_QUESTIONS = frozenset({"isalnum", "isdigit", "isalpha", "isidentifier", "isdecimal", "isnumeric"})
TEXT_KEEPERS = frozenset(
    (
        "strip lstrip rstrip lower upper title encode decode expanduser expandvars removeprefix "
        "removesuffix as_posix casefold with_suffix as_uri"
    ).split()
)
MODEL_METHODS = frozenset({"model_dump", "dict", "model_copy", "copy", "json", "model_dump_json"})
CLEANERS = frozenset(
    (
        "int float len hash ord abs round sum id isinstance issubclass type print hasattr callable range "
        "ast.literal_eval uuid.UUID ipaddress.ip_address ipaddress.ip_network "
        "datetime.date.fromisoformat datetime.datetime.fromisoformat datetime.datetime.strptime open "
        "io.open"
    ).split()
)
CLEAN_PREFIXES = (
    "hashlib.", "logging.", "subprocess.", "os.", "shutil.", "time.", "random.", "secrets.", "math.",
    "asyncio.create_subprocess", "warnings.", "stat.", "platform.",
)  # fmt: skip
"""Their results describe the system or a file, not the caller's text."""
CLEAN_METHODS = frozenset(
    (
        "read_text read_bytes read readline readlines write write_text write_bytes hexdigest digest info "
        "debug warning error exception critical log communicate wait"
    ).split()
)
OBJECTS = frozenset({"git.Repo", "tempfile.mkdtemp"})
COMMON_METHODS = frozenset(
    (
        "get set run read write open close call send execute start stop load save update delete add "
        "remove create list find search query connect process handle join split format items keys values "
        "append extend insert pop copy count index replace strip encode decode register tool info debug "
        "error"
    ).split()
)
