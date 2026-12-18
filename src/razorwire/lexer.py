"""A small, fault-tolerant C# lexer.

It does not build a syntax tree. It produces a *masked* copy of the source, the same length as
the original with newlines preserved, in which:

* comments are replaced by spaces;
* the text inside string and char literals is replaced by spaces (the quotes stay);
* the code inside interpolation holes of ``$"..."`` strings stays visible, so taint flowing
  through ``$"SELECT ... {name}"`` is still seen.

Rules match against the masked text, so they never fire on commented-out code or on words
inside strings, and every offset still maps straight back to the original line and column.
String literal values are kept separately for the rules that need them (SQL keywords,
algorithm names, secrets).
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field


@dataclass(frozen=True)
class StringLit:
    start: int  # offset of the opening quote (or prefix)
    end: int  # offset just past the closing quote
    value: str  # literal text with interpolation holes shown as {}
    interpolated: bool
    verbatim: bool


@dataclass
class Source:
    text: str
    masked: str
    strings: list[StringLit] = field(default_factory=list)
    _line_starts: list[int] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        starts = [0]
        for i, ch in enumerate(self.text):
            if ch == "\n":
                starts.append(i + 1)
        self._line_starts = starts
        self._string_starts = [s.start for s in self.strings]

    def line_of(self, offset: int) -> int:
        """1-based line number of an offset."""
        return bisect.bisect_right(self._line_starts, offset)

    def col_of(self, offset: int) -> int:
        return offset - self._line_starts[self.line_of(offset) - 1] + 1

    def line_text(self, line: int) -> str:
        start = self._line_starts[line - 1]
        end = self._line_starts[line] - 1 if line < len(self._line_starts) else len(self.text)
        return self.text[start:end]

    def strings_in(self, start: int, end: int) -> list[StringLit]:
        i = bisect.bisect_left(self._string_starts, start)
        out = []
        while i < len(self.strings) and self.strings[i].start < end:
            out.append(self.strings[i])
            i += 1
        return out

    def string_at(self, offset: int) -> StringLit | None:
        i = bisect.bisect_right(self._string_starts, offset) - 1
        if i >= 0 and self.strings[i].start <= offset < self.strings[i].end:
            return self.strings[i]
        return None


def _blank(buf: list[str], start: int, end: int) -> None:
    for i in range(start, end):
        if buf[i] != "\n":
            buf[i] = " "


def lex(text: str) -> Source:
    n = len(text)
    buf = list(text)
    strings: list[StringLit] = []
    i = 0

    def scan_string(i: int) -> int:
        """Scan a string literal starting at i (at a prefix or quote). Returns end offset."""
        start = i
        interpolated = verbatim = False
        while i < n and text[i] in "$@":
            if text[i] == "$":
                interpolated = True
            else:
                verbatim = True
            i += 1
        # raw string literal: three or more quotes
        q = 0
        while i + q < n and text[i + q] == '"':
            q += 1
        if q >= 3:
            body_start = i + q
            close = text.find('"' * q, body_start)
            end = n if close < 0 else close + q
            value_chars = list(text[body_start : (close if close >= 0 else n)])
            holes = _mask_holes(text, body_start, close if close >= 0 else n, interpolated, raw=True)
            _blank(buf, body_start, close if close >= 0 else n)
            for hs, he in holes:
                buf[hs:he] = list(text[hs:he])
            strings.append(StringLit(start, end, "".join(value_chars), interpolated, True))
            return end
        i += 1  # opening quote
        body_start = i
        value: list[str] = []
        holes: list[tuple[int, int]] = []
        while i < n:
            ch = text[i]
            if verbatim:
                if ch == '"':
                    if i + 1 < n and text[i + 1] == '"':
                        value.append('"')
                        i += 2
                        continue
                    break
            else:
                if ch == "\\" and i + 1 < n:
                    value.append(text[i : i + 2])
                    i += 2
                    continue
                if ch == '"' or ch == "\n":
                    break
            if interpolated and ch == "}" and i + 1 < n and text[i + 1] == "}":
                value.append("}")
                i += 2
                continue
            if interpolated and ch == "{":
                if i + 1 < n and text[i + 1] == "{":
                    value.append("{")
                    i += 2
                    continue
                hole_end = _hole_end(text, i)
                holes.append((i + 1, hole_end - 1))
                value.append("{}")
                i = hole_end
                continue
            value.append(ch)
            i += 1
        body_end = i
        end = min(i + 1, n)
        _blank(buf, body_start, body_end)
        for hs, he in holes:
            buf[hs:he] = list(text[hs:he])
        strings.append(StringLit(start, end, "".join(value), interpolated, verbatim))
        return end

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            _blank(buf, i, j)
            i = j
        elif ch == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            _blank(buf, i, j)
            i = j
        elif ch == '"' or (ch in "$@" and _starts_string(text, i)):
            i = scan_string(i)
        elif ch == "'":
            j = i + 1
            while j < n and text[j] != "'" and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            _blank(buf, i + 1, min(j, n))
            i = min(j + 1, n)
        else:
            i += 1
    return Source(text=text, masked="".join(buf), strings=strings)


def _starts_string(text: str, i: int) -> bool:
    j = i
    while j < len(text) and j - i < 3 and text[j] in "$@":
        j += 1
    return j < len(text) and text[j] == '"' and j > i


def _hole_end(text: str, i: int) -> int:
    """Given text[i] == '{' opening an interpolation hole, return offset just past its '}'."""
    depth = 0
    j = i
    n = len(text)
    while j < n:
        c = text[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j + 1
        elif c == '"':
            # nested string inside a hole: skip it naively
            k = text.find('"', j + 1)
            j = n if k < 0 else k
        j += 1
    return n


def _mask_holes(text: str, start: int, end: int, interpolated: bool, raw: bool) -> list[tuple[int, int]]:
    if not interpolated:
        return []
    holes = []
    i = start
    while i < end:
        if text[i] == "{":
            if i + 1 < end and text[i + 1] == "{" and not raw:
                i += 2
                continue
            j = _hole_end(text, i)
            holes.append((i + 1, j - 1))
            i = j
        else:
            i += 1
    return holes


def matching(masked: str, open_pos: int, open_ch: str = "(", close_ch: str = ")") -> int:
    """Offset of the bracket matching masked[open_pos]; len(masked) if unbalanced."""
    depth = 0
    for j in range(open_pos, len(masked)):
        c = masked[j]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return len(masked)


def split_args(masked: str, start: int, end: int) -> list[tuple[int, int]]:
    """Split masked[start:end] (inside parentheses) on top-level commas. Returns spans."""
    spans = []
    depth = 0
    seg = start
    for j in range(start, end):
        c = masked[j]
        if c in "([{<":
            depth += 1 if c != "<" else 0
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            spans.append((seg, j))
            seg = j + 1
    if end > seg and masked[seg:end].strip():
        spans.append((seg, end))
    return spans
