"""PDF report renderer built on fpdf2 (core fonts, A4)."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from soc_copilot.exceptions import ReportError
from soc_copilot.reports import content as c
from soc_copilot.reports.models import IncidentReport

MARGIN = 15
LABEL_WIDTH = 28
BULLET_INDENT = 3
SEVERITY_COLOURS = {
    "critical": (183, 28, 28),
    "high": (230, 81, 0),
    "medium": (191, 126, 0),
    "low": (46, 125, 50),
    "informational": (84, 110, 122),
}
INK = (33, 37, 41)
MUTED = (110, 117, 125)
ACCENT = (25, 55, 95)
HIGHLIGHT = (255, 243, 224)

CHARACTER_MAP = str.maketrans({
    "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2013": "-", "\u2014": "-",
    "\u2026": "...", "\u2192": "->", "\u00a0": " ", "\t": " ",
})


def latin1(text: str) -> str:
    """Core PDF fonts only cover Latin-1; map common symbols and replace the rest with '?'."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(text).translate(CHARACTER_MAP))
    return text.encode("latin-1", "replace").decode("latin-1")


@lru_cache(maxsize=1)
def _document_class() -> Any:
    from fpdf import FPDF

    class ReportDocument(FPDF):
        footer_label = ""

        def footer(self) -> None:
            self.set_y(-12)
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(*MUTED)
            self.cell(0, 6, f"{self.footer_label} - page {self.page_no()}/{{nb}}", align="C")

    return ReportDocument


class _Writer:
    def __init__(self, report: IncidentReport) -> None:
        self.report = report
        self.pdf = _document_class()(orientation="P", unit="mm", format="A4")
        self.pdf.set_margins(MARGIN, MARGIN, MARGIN)
        self.pdf.set_auto_page_break(auto=True, margin=18)
        self.pdf.alias_nb_pages()
        self.pdf.footer_label = latin1(f"{c.PRODUCT_NAME} - {report.incident.incident_id}")
        self.pdf.set_title(latin1(f"Incident report {report.incident.incident_id}"))
        self.pdf.set_author(c.PRODUCT_NAME)
        self.pdf.set_creation_date(report.generated_at)
        self.pdf.add_page()

    # Primitives

    def _font(self, style: str = "", size: float = 10, family: str = "Helvetica",
              colour: tuple[int, int, int] = INK) -> None:
        self.pdf.set_font(family, style, size)
        self.pdf.set_text_color(*colour)

    def _paragraph(self, text: str, height: float = 5, **fill: Any) -> None:
        self.pdf.multi_cell(0, height, latin1(text), align="L", new_x="LMARGIN", new_y="NEXT", **fill)

    def _bullet(self, text: str, indent: float = BULLET_INDENT) -> None:
        self._font()
        self.pdf.set_x(MARGIN + indent)
        self.pdf.cell(4, 5, "-")
        self._paragraph(text)

    def _heading(self, title: str, level: int = 1) -> None:
        if self.pdf.will_page_break(30):
            self.pdf.add_page()
        if level == 1:
            self.pdf.ln(3)
            self._font("B", 13, colour=ACCENT)
            self._paragraph(title, height=7)
            y = self.pdf.get_y()
            self.pdf.set_draw_color(*ACCENT)
            self.pdf.line(MARGIN, y, self.pdf.w - MARGIN, y)
            self.pdf.ln(2)
        else:
            self.pdf.ln(1.5)
            self._font("B", 10)
            self._paragraph(title)

    # Sections

    def title_block(self) -> None:
        incident = self.report.incident
        self._font("B", 20)
        self._paragraph(c.REPORT_TITLE, height=10)
        self._font("", 9, colour=MUTED)
        self._paragraph(f"{c.PRODUCT_NAME} - generated {c.format_generated(self.report.generated_at)}")
        self.pdf.ln(2)
        colour = SEVERITY_COLOURS.get(str(incident.severity), MUTED)
        self.pdf.set_fill_color(*colour)
        self._font("B", 11, colour=(255, 255, 255))
        banner = f" {str(incident.severity).upper()}  |  {incident.incident_id}  |  {incident.status}"
        self.pdf.cell(0, 9, latin1(banner), fill=True, new_x="LMARGIN", new_y="NEXT")

    def overview(self) -> None:
        self._heading(c.TITLE_OVERVIEW)
        for label, value in c.overview_rows(self.report):
            self._font("B")
            self.pdf.cell(LABEL_WIDTH, 5.5, latin1(label))
            self._font()
            self._paragraph(value, height=5.5)
        self.pdf.ln(2)
        self._font()
        self._paragraph(self.report.incident.summary)

    def bullets(self, title: str, items: list[str]) -> None:
        self._heading(title)
        for item in items:
            self._bullet(item)

    def timeline(self) -> None:
        self._heading(c.TITLE_TIMELINE)
        rows = c.timeline_rows(self.report)
        if not rows:
            self._bullet(c.NONE_ITEM)
        for row in rows:
            self._font("", 7.5, family="Courier")
            if row.from_alert:
                self.pdf.set_fill_color(*HIGHLIGHT)
            self._paragraph(f"{'*' if row.from_alert else ' '} {row.text}", height=4,
                            fill=row.from_alert)
        self._font("I", 8, colour=MUTED)
        self._paragraph(c.TIMELINE_LEGEND, height=5)

    def ai_analysis(self) -> None:
        ai = c.ai_content(self.report)
        if ai is None:
            return
        self._heading(c.TITLE_AI)
        self._font("", 9, colour=MUTED)
        self._paragraph(ai.header)
        self._font("I", 9, colour=MUTED)
        self._paragraph("AI output is an aid, not a verdict.")
        self._heading("Assessment", level=2)
        self._font()
        self._paragraph(ai.assessment)
        self._heading("Executive summary", level=2)
        self._font()
        self._paragraph(ai.summary)
        for title, items in ai.groups:
            self._heading(title, level=2)
            for item in items:
                self._bullet(item)

    def closing(self) -> None:
        self.bullets(c.TITLE_NOTES, c.note_items(self.report))
        self.pdf.ln(3)
        self._font("I", 9, colour=MUTED)
        self._paragraph(c.DISCLAIMER)

    def render(self) -> bytes:
        self.title_block()
        self.overview()
        self.bullets(c.TITLE_PATTERNS, c.pattern_items(self.report))
        self.bullets(c.TITLE_ALERTS, c.alert_items(self.report))
        self.bullets(c.TITLE_MITRE, c.mitre_items(self.report))
        self.timeline()
        self.bullets(c.TITLE_PLAYBOOK, c.playbook_items(self.report))
        self.ai_analysis()
        self.closing()
        return bytes(self.pdf.output())


def render_pdf(report: IncidentReport) -> bytes:
    try:
        from fpdf.errors import FPDFException
    except ImportError as exc:
        raise ReportError("PDF reports need the 'fpdf2' package: pip install fpdf2") from exc
    try:
        return _Writer(report).render()
    except FPDFException as exc:
        raise ReportError(f"Could not render the PDF report: {exc}") from exc
