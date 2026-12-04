"""Splits Markdown/text documents into heading-aware chunks sized for a small embedding model."""

from __future__ import annotations

import re
from dataclasses import dataclass

_HEADING = re.compile(r"^(#{1,6})\s+(.*)$")


@dataclass(frozen=True, slots=True)
class TextChunk:
    title: str
    text: str


def _split_long(text: str, max_chars: int, overlap: int) -> list[str]:
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    pieces: list[str] = []
    current = ""
    for paragraph in paragraphs:
        while len(paragraph) > max_chars:
            pieces.append(paragraph[:max_chars])
            paragraph = paragraph[max_chars - overlap:]
        if current and len(current) + len(paragraph) + 2 > max_chars:
            pieces.append(current)
            current = current[-overlap:] + "\n\n" + paragraph if overlap else paragraph
        else:
            current = f"{current}\n\n{paragraph}" if current else paragraph
    if current:
        pieces.append(current)
    return pieces


def chunk_markdown(text: str, document_title: str, max_chars: int = 1200, overlap: int = 150) -> list[TextChunk]:
    """One chunk per section (split further when long). Section titles keep their parent heading."""
    sections: list[tuple[str, list[str]]] = []
    headings: dict[int, str] = {}
    current_title = document_title
    current_lines: list[str] = []

    for line in text.splitlines():
        match = _HEADING.match(line)
        if match:
            if any(l.strip() for l in current_lines):
                sections.append((current_title, current_lines))
            level, heading = len(match.group(1)), match.group(2).strip()
            headings = {lvl: h for lvl, h in headings.items() if lvl < level}
            headings[level] = heading
            if level == 1:
                document_title = heading
            current_title = " > ".join(headings[lvl] for lvl in sorted(headings))
            current_lines = []
        else:
            current_lines.append(line)
    if any(l.strip() for l in current_lines):
        sections.append((current_title, current_lines))

    chunks: list[TextChunk] = []
    for title, lines in sections:
        body = "\n".join(lines).strip()
        for piece in _split_long(body, max_chars, overlap):
            chunks.append(TextChunk(title=title or document_title, text=piece))
    return chunks
