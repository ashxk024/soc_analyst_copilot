"""Plain-text report renderer (100 columns)."""

from __future__ import annotations

import textwrap

from soc_copilot.reports import content as c
from soc_copilot.reports.models import IncidentReport

WIDTH = 100
LABEL_WIDTH = 11
HANGING = "  "


def _fill(text: str, first: str = "", rest: str = HANGING) -> str:
    return textwrap.fill(text, WIDTH, initial_indent=first, subsequent_indent=rest)


def _wrap(text: str, first: str = "", rest: str = HANGING) -> str:
    return _fill(" ".join(text.split()), first, rest)


def _bullets(items: list[str]) -> list[str]:
    return [_wrap(item, "- ") for item in items]


def _section(title: str, lines: list[str]) -> list[str]:
    title = title.upper()
    return [title, "-" * len(title), *lines, ""]


def render_text(report: IncidentReport) -> str:
    rule = "=" * WIDTH
    out = [rule, f"{c.PRODUCT_NAME.upper()} - {c.REPORT_TITLE.upper()}",
           f"Generated: {c.format_generated(report.generated_at)}", rule, ""]

    overview = [_fill(f"{label.ljust(LABEL_WIDTH)} : {' '.join(value.split())}")
                for label, value in c.overview_rows(report)]
    out += _section(c.TITLE_OVERVIEW, [*overview, "", _wrap(report.incident.summary)])
    out += _section(c.TITLE_PATTERNS, _bullets(c.pattern_items(report)))
    out += _section(c.TITLE_ALERTS, _bullets(c.alert_items(report)))
    out += _section(c.TITLE_MITRE, _bullets(c.mitre_items(report)))

    timeline = [_wrap(row.text, ("* " if row.from_alert else "  ")) for row in c.timeline_rows(report)]
    out += _section(c.TITLE_TIMELINE, [*(timeline or [c.NONE_ITEM]), c.TIMELINE_LEGEND])
    out += _section(c.TITLE_PLAYBOOK, _bullets(c.playbook_items(report)))

    ai = c.ai_content(report)
    if ai:
        lines = [_wrap(ai.header), "AI output is an aid, not a verdict.", "",
                 _wrap(f"Assessment : {ai.assessment}"), "", "Executive summary", _wrap(ai.summary, "  ")]
        for title, items in ai.groups:
            lines += ["", title, *(_wrap(item, "  - ", "    ") for item in items)]
        out += _section(c.TITLE_AI, lines)

    out += _section(c.TITLE_NOTES, _bullets(c.note_items(report)))
    out.append(c.DISCLAIMER)
    return "\n".join(out) + "\n"
