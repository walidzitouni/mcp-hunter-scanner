"""Find, decode and safely display characters that a reader cannot see."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

ZWNJ, ZWJ = "\u200c", "\u200d"
BLACK_FLAG = "\U0001f3f4"
FLAG_TAGS = frozenset({"gbeng", "gbsct", "gbwls"})
"""England, Scotland and Wales: the only flags in general use that are built from tag characters."""
BIDI = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
INVISIBLE = frozenset("\u200b\u2060\u2061\u2062\u2063\u2064\ufeff\u180e\u115f\u1160\u3164\uffa0\u00ad\u034f")


@dataclass(frozen=True, slots=True)
class Hidden:
    kind: str
    """tag, selector, zero-width, direction, control or private"""
    start: int
    text: str

    @property
    def decoded(self) -> str:
        """The message carried by tag characters or variation selectors, if there is one."""
        if self.kind == "tag":
            return "".join(chr(ord(c) - 0xE0000) for c in self.text if 0xE0020 <= ord(c) <= 0xE007E)
        if self.kind == "selector":
            raw = bytes(_selector_byte(c) for c in self.text)
            text = raw.decode("utf-8", "ignore")
            return text if text.isprintable() else ""
        return ""


def _is_selector(char: str) -> bool:
    return "\ufe00" <= char <= "\ufe0f" or 0xE0100 <= ord(char) <= 0xE01EF


def _selector_byte(char: str) -> int:
    code = ord(char)
    return code - 0xFE00 if code <= 0xFE0F else code - 0xE0100 + 16


def _kind(text: str, index: int) -> str | None:
    char = text[index]
    code = ord(char)
    before = text[index - 1] if index else ""
    after = text[index + 1] if index + 1 < len(text) else ""
    if char in "\n\r\t" or 0x20 <= code < 0x7F:
        return None
    if 0xE0000 <= code <= 0xE007F:
        return "tag"
    if _is_selector(char):
        # One selector after a symbol or ideograph is normal. Runs of them, or one after a letter, are not.
        normal = before and (not before.isascii() or before in "0123456789#*") and not _is_selector(before)
        return None if normal and not (after and _is_selector(after)) else "selector"
    if char in (ZWJ, ZWNJ):
        # They join emoji and shape letters in scripts such as Persian or Hindi, never plain ASCII.
        normal = before and after and not before.isascii() and not after.isascii()
        return None if normal and before not in (ZWJ, ZWNJ) else "zero-width"
    if char in BIDI:
        return "direction"
    if char == "\ufeff" and index == 0:
        return None
    if char in INVISIBLE:
        return "zero-width"
    category = unicodedata.category(char)
    if category == "Cc":
        return "control"
    return "private" if category == "Co" else None


def find_hidden(text: str) -> list[Hidden]:
    """Runs of hidden characters, without the ones that ordinary text needs."""
    found: list[Hidden] = []
    index = 0
    while index < len(text):
        kind = _kind(text, index)
        if kind is None:
            index += 1
            continue
        end = index + 1
        while end < len(text) and _kind(text, end) == kind:
            end += 1
        run = Hidden(kind, index, text[index:end])
        flag = kind == "tag" and text[index - 1 : index] == BLACK_FLAG and run.decoded in FLAG_TAGS
        if not flag:
            found.append(run)
        index = end
    return found


def scripts(word: str) -> set[str]:
    """Which of the three easily confused alphabets a word uses."""
    names = (unicodedata.name(c, "").split(" ")[0] for c in word if c.isalpha())
    return {n for n in names if n in ("LATIN", "CYRILLIC", "GREEK")}


def visible(text: str) -> str:
    """Text that is safe to print: everything invisible or terminal-controlling becomes an escape."""
    result = []
    for char in text:
        if char in "\n\t" or (char.isprintable() and not _is_selector(char)):
            result.append(char)
        else:
            result.append(f"\\u{{{ord(char):x}}}")
    return "".join(result)
