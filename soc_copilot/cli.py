"""Command-line interface: python -m soc_copilot <command> [options]"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from soc_copilot import __version__
from soc_copilot.config import load_settings
from soc_copilot.detection.models import ALERT_STATUSES, Severity
from soc_copilot.exceptions import SocCopilotError
from soc_copilot.ingestion.parsers import PARSERS
from soc_copilot.ingestion.service import AUTO_FORMAT
from soc_copilot.investigation.models import INCIDENT_STATUSES
from soc_copilot.investigation.timeline import build_timeline
from soc_copilot.logging_setup import configure_logging
from soc_copilot.models import IngestionStats
from soc_copilot.reports.builder import REPORT_FORMATS, build_incident_report, write_report
from soc_copilot.services import AppContext

logger = logging.getLogger("soc_copilot.cli")

EXIT_OK = 0
EXIT_FAILURE = 1
AI_MODES = ["local", "cloud", "auto"]


# Argument parsing

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc_copilot", description="SOC Analyst Copilot")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--db", type=Path, help="SQLite database path (overrides SOC_DB_PATH)")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("init-db", help="create or upgrade the database schema")

    import_cmd = commands.add_parser("import", help="import log files or folders")
    import_cmd.add_argument("paths", nargs="+", type=Path)
    import_cmd.add_argument("--format", default=AUTO_FORMAT, choices=[AUTO_FORMAT, *sorted(PARSERS)])
    import_cmd.add_argument("-r", "--recursive", action="store_true")
    import_cmd.add_argument("--show-errors", action="store_true")

    commands.add_parser("stats", help="show database statistics")

    events_cmd = commands.add_parser("events", help="list stored events, newest first")
    events_cmd.add_argument("--limit", type=int, default=20)
    events_cmd.add_argument("--host")
    events_cmd.add_argument("--user", dest="username")
    events_cmd.add_argument("--ip", dest="source_ip")
    events_cmd.add_argument("--event-id")
    events_cmd.add_argument("--source-type", choices=["windows", "linux", "generic"])
    events_cmd.add_argument("--outcome", choices=["success", "failure", "unknown"])
    events_cmd.add_argument("--search", help="text contained in the message")

    commands.add_parser("detect", help="run the detection rules over all events")

    alerts_cmd = commands.add_parser("alerts", help="list alerts")
    alerts_cmd.add_argument("--limit", type=int, default=30)
    alerts_cmd.add_argument("--min-severity", choices=[s.value for s in Severity])
    alerts_cmd.add_argument("--status", choices=ALERT_STATUSES)
    alerts_cmd.add_argument("--rule")
    alerts_cmd.add_argument("--search")

    alert_cmd = commands.add_parser("alert", help="show one alert with its evidence events")
    alert_cmd.add_argument("alert_id")

    alert_status = commands.add_parser("alert-status", help="change an alert's status")
    alert_status.add_argument("alert_id")
    alert_status.add_argument("status", choices=ALERT_STATUSES)

    analyze_cmd = commands.add_parser("analyze", help="AI analysis of an alert")
    analyze_cmd.add_argument("alert_id")
    analyze_cmd.add_argument("--mode", choices=AI_MODES)

    commands.add_parser("kb-ingest", help="index the knowledge base documents into ChromaDB")
    kb_search = commands.add_parser("kb-search", help="search the knowledge base")
    kb_search.add_argument("query")
    kb_search.add_argument("-k", type=int, default=4)

    commands.add_parser("correlate", help="group related alerts into incidents")

    incidents_cmd = commands.add_parser("incidents", help="list incidents")
    incidents_cmd.add_argument("--limit", type=int, default=30)
    incidents_cmd.add_argument("--status", choices=INCIDENT_STATUSES)

    timeline_cmd = commands.add_parser("timeline", help="show an incident timeline")
    timeline_cmd.add_argument("incident_id")

    incident_status = commands.add_parser("incident-status", help="change an incident's status")
    incident_status.add_argument("incident_id")
    incident_status.add_argument("status", choices=INCIDENT_STATUSES)

    investigate_cmd = commands.add_parser("investigate", help="AI investigation of an incident")
    investigate_cmd.add_argument("incident_id")
    investigate_cmd.add_argument("--mode", choices=AI_MODES)

    report_cmd = commands.add_parser("report", help="export an incident report")
    report_cmd.add_argument("incident_id")
    report_cmd.add_argument("--format", choices=REPORT_FORMATS, default="txt")
    report_cmd.add_argument("--output-dir", type=Path)

    pipeline_cmd = commands.add_parser("pipeline", help="import, detect and correlate in one step")
    pipeline_cmd.add_argument("paths", nargs="+", type=Path)
    pipeline_cmd.add_argument("-r", "--recursive", action="store_true")

    commands.add_parser("health", help="check database, AI providers and knowledge base")
    return parser


# Output helpers

def _print_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> None:
    text_rows = [["" if cell is None else str(cell) for cell in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in text_rows:
        widths = [max(width, len(cell)) for width, cell in zip(widths, row)]
    line = "  ".join("{:<%d}" % width for width in widths)
    print(line.format(*headers))
    print("  ".join("-" * width for width in widths))
    for row in text_rows:
        print(line.format(*row))


def _shorten(text: str, limit: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _print_ingestion_report(results: list[IngestionStats], show_errors: bool) -> None:
    print("\nIngestion results")
    _print_table(
        ["File", "Format", "Status", "Seen", "Parsed", "Inserted", "Dupes", "Failed", "Secs"],
        [
            [Path(r.source_file).name, r.format_name, r.status, r.records_seen, r.parsed,
             r.inserted, r.duplicates, r.failed, f"{r.duration_seconds:.2f}"]
            for r in results
        ],
    )
    totals = {
        "files": len(results),
        "failed files": sum(1 for r in results if r.status != "completed"),
        "records": sum(r.records_seen for r in results),
        "inserted": sum(r.inserted for r in results),
        "duplicates": sum(r.duplicates for r in results),
        "parse errors": sum(r.failed for r in results),
    }
    print("\nTotals: " + ", ".join(f"{key}={value}" for key, value in totals.items()))
    for result in results:
        if result.error_message:
            print(f"  ! {Path(result.source_file).name}: {result.error_message}")
        if show_errors:
            for error in result.sample_errors:
                print(f"  - {Path(result.source_file).name}:{error.line_number} "
                      f"{error.reason} | {_shorten(error.raw, 80)}")


def _print_list(title: str, items: list[str]) -> None:
    print(f"\n{title}")
    for item in items or ["(none)"]:
        print(f"  - {item}")


def _print_ai_result(record: dict[str, Any], summary_key: str) -> None:
    result = record["result"]
    routing = result.get("routing", {})
    print(f"\nAI analysis #{record['id']} by {record['provider']} / {record['model']} "
          f"(mode={routing.get('mode')}, sanitized={record['sanitized']}, {routing.get('duration_seconds')}s)")
    for error in routing.get("fallback_errors", []):
        print(f"  ! fallback: {error}")
    if routing.get("knowledge_note"):
        print(f"  note: {routing['knowledge_note']}")
    print(f"\nAssessment: {result['assessment']}  (confidence: {result['confidence']})")
    print(f"\n{result.get(summary_key, '')}")
    for key in ("why_suspicious", "attack_stages"):
        if key in result:
            _print_list(key.replace("_", " ").capitalize(), result[key])
    _print_list("Observed evidence (verified)", [
        f"{item['statement']} [{', '.join(f'E{r}' for r in item['event_refs'])}]"
        for item in result["observed_evidence"]
    ])
    _print_list("Hypotheses (not confirmed)", [
        f"({item['confidence']}) {item['statement']}" for item in result["hypotheses"]
    ])
    _print_list("Benign explanations", result.get("benign_explanations", []))
    for key in ("investigation_steps", "recommended_actions", "open_questions", "playbook_actions"):
        if key in result:
            _print_list(key.replace("_", " ").capitalize(), result[key])
    cited = [f"{s['ref']} {s['title']} ({s['source']})" for s in result.get("knowledge_sources", []) if s["cited"]]
    if cited:
        _print_list("Knowledge sources cited", cited)
    if result.get("guardrail_notes"):
        _print_list("Guardrail corrections", result["guardrail_notes"])


# Commands

def cmd_init_db(ctx: AppContext, _: argparse.Namespace) -> int:
    print(f"Database initialized at {ctx.settings.db_path}")
    return EXIT_OK


def cmd_import(ctx: AppContext, args: argparse.Namespace) -> int:
    results = ctx.ingestion.ingest_paths(args.paths, args.format, args.recursive)
    _print_ingestion_report(results, args.show_errors)
    return EXIT_OK if all(r.status == "completed" for r in results) else EXIT_FAILURE


def cmd_stats(ctx: AppContext, _: argparse.Namespace) -> int:
    stats = ctx.events.get_statistics()
    print("\nDatabase statistics")
    print(f"  Database           : {ctx.events.db_path}")
    print(f"  Total events       : {stats['total_events']}")
    print(f"  Without timestamp  : {stats['events_without_timestamp']}")
    print(f"  First event (UTC)  : {stats['first_seen'] or '-'}")
    print(f"  Last event (UTC)   : {stats['last_seen'] or '-'}")
    print(f"  Ingestion runs     : {stats['ingestion_runs']}")
    print(f"  Incidents          : {ctx.incidents.count()}")
    sections = [
        ("By source type", "by_source_type"), ("By outcome", "by_outcome"), ("Top hosts", "top_hosts"),
        ("Top users", "top_users"), ("Top source IPs", "top_source_ips"), ("Top event IDs", "top_event_ids"),
    ]
    for title, key in sections:
        print(f"\n{title}")
        if stats[key]:
            _print_table(["Value", "Count"], stats[key])
        else:
            print("  (none)")
    print("\nAlerts by severity")
    _print_table(["Severity", "Count"], list(ctx.alerts.severity_counts().items())[::-1])
    runs = ctx.events.recent_ingestion_runs()
    if runs:
        print("\nRecent ingestion runs")
        _print_table(
            ["Completed (UTC)", "File", "Status", "Inserted", "Dupes", "Failed"],
            [[r["completed_at"][:19], Path(r["source_file"]).name, r["status"],
              r["inserted"], r["duplicates"], r["failed"]] for r in runs],
        )
    return EXIT_OK


def cmd_events(ctx: AppContext, args: argparse.Namespace) -> int:
    events = ctx.events.query_events(
        limit=args.limit, text=args.search, host=args.host, username=args.username,
        source_ip=args.source_ip, event_id=args.event_id, source_type=args.source_type,
        outcome=args.outcome,
    )
    if not events:
        print("No matching events.")
        return EXIT_OK
    _print_table(
        ["ID", "Timestamp (UTC)", "Src", "EventID", "Host", "User", "Source IP", "Outcome", "Message"],
        [[e["id"], (e["timestamp"] or "-")[:19], e["source_type"], e["event_id"], e["host"],
          e["username"], e["source_ip"], e["outcome"], _shorten(e["message"], 60)] for e in events],
    )
    return EXIT_OK


def cmd_detect(ctx: AppContext, _: argparse.Namespace) -> int:
    result = ctx.detection.run()
    print(f"\nScanned {result.events_scanned} events: {result.new_alerts} new alert(s), "
          f"{result.updated_alerts} updated.")
    _print_table(["Rule", "Matches"], sorted(result.by_rule.items()))
    for rule_id, error in result.rule_errors.items():
        print(f"  ! rule {rule_id} failed: {error}")
    return EXIT_FAILURE if result.rule_errors else EXIT_OK


def cmd_alerts(ctx: AppContext, args: argparse.Namespace) -> int:
    alerts = ctx.alerts.list_alerts(
        limit=args.limit, min_severity=Severity(args.min_severity) if args.min_severity else None,
        status=args.status, rule_id=args.rule, text=args.search,
    )
    if not alerts:
        print("No matching alerts.")
        return EXIT_OK
    _print_table(
        ["Alert ID", "Severity", "Rule", "Status", "Last seen (UTC)", "Events", "Title"],
        [[a.alert_id, str(a.severity).upper(), a.rule_id, a.status,
          a.last_seen.strftime("%Y-%m-%d %H:%M:%S") if a.last_seen else "-", a.event_count,
          _shorten(a.title, 70)] for a in alerts],
    )
    return EXIT_OK


def cmd_alert(ctx: AppContext, args: argparse.Namespace) -> int:
    alert = ctx.alerts.get_alert(args.alert_id)
    print(f"\n{alert.alert_id}  [{str(alert.severity).upper()}]  {alert.title}")
    print(f"Rule: {alert.rule_id} {alert.rule_name}   Status: {alert.status}")
    print(f"MITRE: {', '.join(alert.mitre_techniques) or '-'}")
    print(f"\n{alert.description}\n\nRule evidence: {json.dumps(alert.evidence, default=str)}\n")
    events = ctx.events.get_events_by_ids(alert.event_ids)
    _print_table(
        ["ID", "Timestamp (UTC)", "Host", "User", "Source IP", "Message"],
        [[e.id, e.timestamp.strftime("%Y-%m-%d %H:%M:%S") if e.timestamp else "-", e.host,
          e.username, e.source_ip, e.short_description(70)] for e in events],
    )
    latest = ctx.analyses.latest("alert", alert.alert_id)
    if latest:
        _print_ai_result(latest, "summary")
    return EXIT_OK


def cmd_alert_status(ctx: AppContext, args: argparse.Namespace) -> int:
    alert = ctx.alerts.update_status(args.alert_id, args.status)
    print(f"{alert.alert_id} status is now '{alert.status}'.")
    return EXIT_OK


def cmd_analyze(ctx: AppContext, args: argparse.Namespace) -> int:
    print(f"Analysing {args.alert_id} (this can take a minute on CPU)...")
    _print_ai_result(ctx.analyzer.analyze_alert(args.alert_id, mode=args.mode), "summary")
    return EXIT_OK


def cmd_kb_ingest(ctx: AppContext, _: argparse.Namespace) -> int:
    result = ctx.knowledge.ingest_directory(ctx.settings.knowledge_dir)
    print(f"Indexed {result.documents} document(s), {result.chunks} chunk(s) from {ctx.settings.knowledge_dir}")
    for skipped in result.skipped:
        print(f"  ! skipped {skipped}")
    return EXIT_OK


def cmd_kb_search(ctx: AppContext, args: argparse.Namespace) -> int:
    chunks = ctx.knowledge.search(args.query, k=args.k)
    if not chunks:
        print("No results (is the knowledge base indexed? run kb-ingest).")
    for chunk in chunks:
        print(f"\n[{chunk.score:.3f}] {chunk.title}  ({chunk.source})\n  {_shorten(chunk.text, 300)}")
    return EXIT_OK


def cmd_correlate(ctx: AppContext, _: argparse.Namespace) -> int:
    result = ctx.correlation.run()
    print(f"Correlated {result.alerts_considered} alerts into {result.incidents} incident(s) "
          f"({result.new_incidents} new, {result.removed_incidents} removed).")
    return EXIT_OK


def cmd_incidents(ctx: AppContext, args: argparse.Namespace) -> int:
    incidents = ctx.incidents.list_incidents(limit=args.limit, status=args.status)
    if not incidents:
        print("No incidents. Run 'detect' and 'correlate' first.")
        return EXIT_OK
    _print_table(
        ["Incident ID", "Severity", "Status", "Alerts", "First seen (UTC)", "Title"],
        [[i.incident_id, str(i.severity).upper(), i.status, len(i.alert_ids),
          i.first_seen.strftime("%Y-%m-%d %H:%M") if i.first_seen else "-", _shorten(i.title, 80)]
         for i in incidents],
    )
    return EXIT_OK


def cmd_timeline(ctx: AppContext, args: argparse.Namespace) -> int:
    incident = ctx.incidents.get_incident(args.incident_id)
    print(f"\n{incident.incident_id} [{str(incident.severity).upper()}] {incident.title}\n{incident.summary}")
    _print_list("Patterns", incident.patterns)
    print()
    entries = build_timeline(incident, ctx.events, ctx.alerts)
    _print_table(
        ["", "Timestamp (UTC)", "Event", "Host", "User", "Source IP", "Severity", "Summary"],
        [["*" if e.kind == "alert_evidence" else "", (e.timestamp or "-")[:19], f"E{e.event_row_id}",
          e.host, e.username, e.source_ip, e.severity or "", _shorten(e.summary, 60)] for e in entries],
    )
    print("\n* = evidence referenced by an alert")
    return EXIT_OK


def cmd_incident_status(ctx: AppContext, args: argparse.Namespace) -> int:
    incident = ctx.incidents.update_status(args.incident_id, args.status)
    print(f"{incident.incident_id} status is now '{incident.status}'.")
    return EXIT_OK


def cmd_investigate(ctx: AppContext, args: argparse.Namespace) -> int:
    print(f"Investigating {args.incident_id} (this can take a few minutes on CPU)...")
    _print_ai_result(ctx.investigator.investigate(args.incident_id, mode=args.mode), "executive_summary")
    return EXIT_OK


def cmd_report(ctx: AppContext, args: argparse.Namespace) -> int:
    report = build_incident_report(args.incident_id, ctx.events, ctx.alerts, ctx.incidents, ctx.analyses)
    path = write_report(report, args.format, args.output_dir or ctx.settings.reports_dir)
    print(f"Report written to {path}")
    return EXIT_OK


def cmd_pipeline(ctx: AppContext, args: argparse.Namespace) -> int:
    results = ctx.ingestion.ingest_paths(args.paths, AUTO_FORMAT, args.recursive)
    _print_ingestion_report(results, False)
    detection = ctx.detection.run()
    print(f"\nDetection: {detection.new_alerts} new alert(s), {detection.updated_alerts} updated")
    correlation = ctx.correlation.run()
    print(f"Correlation: {correlation.incidents} incident(s)")
    return EXIT_OK if all(r.status == "completed" for r in results) else EXIT_FAILURE


def cmd_health(ctx: AppContext, _: argparse.Namespace) -> int:
    health = ctx.health()
    print(f"\nDatabase      : {'OK' if health['database']['available'] else 'UNAVAILABLE'} ({health['database']['path']})")
    print(f"AI mode       : {health['ai_mode']}  (cloud enabled: {health['cloud_enabled']}, "
          f"configured: {health['cloud_configured']}, used today: {health['cloud_requests_today']}/"
          f"{health['cloud_daily_limit']})")
    for provider in health["providers"]:
        state = "OK" if provider["available"] else "UNAVAILABLE"
        print(f"Provider      : {provider['provider']} / {provider['model']}: {state} - {provider['detail']}")
    embedding = health["embedding"]
    print(f"Embeddings    : {embedding['model']}: {'OK' if embedding['available'] else 'UNAVAILABLE'} - {embedding['detail']}")
    kb = health["knowledge_base"]
    print(f"Knowledge base: {kb['chunks'] if kb['chunks'] is not None else '-'} chunks ({kb['detail']})")
    return EXIT_OK


COMMANDS: dict[str, Callable[[AppContext, argparse.Namespace], int]] = {
    "init-db": cmd_init_db, "import": cmd_import, "stats": cmd_stats, "events": cmd_events,
    "detect": cmd_detect, "alerts": cmd_alerts, "alert": cmd_alert, "alert-status": cmd_alert_status,
    "analyze": cmd_analyze, "kb-ingest": cmd_kb_ingest, "kb-search": cmd_kb_search,
    "correlate": cmd_correlate, "incidents": cmd_incidents, "timeline": cmd_timeline,
    "incident-status": cmd_incident_status, "investigate": cmd_investigate, "report": cmd_report,
    "pipeline": cmd_pipeline, "health": cmd_health,
}


def main(argv: Sequence[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    args = build_parser().parse_args(argv)
    try:
        settings = load_settings()
        if args.db:
            settings = dataclasses.replace(settings, db_path=args.db.resolve())
        configure_logging("DEBUG" if args.verbose else settings.log_level, settings.log_file)
        ctx = AppContext(settings).initialize()
        return COMMANDS[args.command](ctx, args)
    except SocCopilotError as exc:
        logger.debug("Command failed", exc_info=True)
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
