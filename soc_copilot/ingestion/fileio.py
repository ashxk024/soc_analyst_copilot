"""File reading helpers that cope with the encodings Windows tools produce."""

from __future__ import annotations

import codecs
from collections.abc import Iterator
from pathlib import Path

# Windows PowerShell 5.1 writes UTF-16 LE with a BOM by default (Out-File, '>').
_BOM_ENCODINGS: tuple[tuple[bytes, str], ...] = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def detect_encoding(path: Path) -> str:
    with path.open("rb") as handle:
        head = handle.read(4)
    for bom, encoding in _BOM_ENCODINGS:
        if head.startswith(bom):
            return encoding
    return "utf-8"


def open_text(path: Path):
    """Open a log file for reading with BOM-aware decoding; undecodable bytes are replaced."""
    return path.open("r", encoding=detect_encoding(path), errors="replace", newline=None)


def iter_lines(path: Path) -> Iterator[tuple[int, str]]:
    """Yield (line_number, line) pairs with trailing newlines removed. Streams the file."""
    with open_text(path) as handle:
        for line_number, line in enumerate(handle, 1):
            yield line_number, line.rstrip("\r\n")


def read_head(path: Path, max_lines: int = 50) -> list[str]:
    lines: list[str] = []
    for _, line in iter_lines(path):
        lines.append(line)
        if len(lines) >= max_lines:
            break
    return lines
