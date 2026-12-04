"""Configurable IP threat intelligence loaded from a CSV file (indicator,severity,description)."""

from __future__ import annotations

import csv
import ipaddress
import logging
from dataclasses import dataclass
from pathlib import Path

from soc_copilot.detection.models import Severity
from soc_copilot.exceptions import DetectionError

logger = logging.getLogger(__name__)

IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class ThreatIntelEntry:
    indicator: str
    network: IpNetwork
    severity: Severity
    description: str


class ThreatIntel:
    def __init__(self, entries: list[ThreatIntelEntry] | None = None) -> None:
        # Most specific networks first, so a /32 entry wins over a /24 that contains it
        self.entries = sorted(entries or [], key=lambda e: e.network.prefixlen, reverse=True)

    def __len__(self) -> int:
        return len(self.entries)

    @classmethod
    def from_csv(cls, path: Path) -> ThreatIntel:
        if not path.is_file():
            logger.warning("Threat intelligence file %s not found; IP rule disabled", path)
            return cls()

        entries: list[ThreatIntelEntry] = []
        try:
            with path.open(encoding="utf-8-sig", newline="") as handle:
                rows = [row for row in csv.reader(handle) if row and not row[0].startswith("#")]
        except OSError as exc:
            raise DetectionError(f"cannot read threat intelligence file {path}: {exc}") from exc

        for line_number, row in enumerate(rows, 1):
            if row[0].strip().lower() == "indicator":
                continue
            try:
                indicator = row[0].strip()
                severity = Severity((row[1].strip() if len(row) > 1 else "medium").lower())
                description = row[2].strip() if len(row) > 2 else "listed in threat intelligence"
                network = ipaddress.ip_network(indicator, strict=False)
            except ValueError as exc:
                logger.warning("Skipping threat intel row %d (%s): %s", line_number, row, exc)
                continue
            entries.append(ThreatIntelEntry(indicator, network, severity, description))
        logger.info("Loaded %d threat intelligence indicators from %s", len(entries), path)
        return cls(entries)

    def lookup(self, address: str | None) -> ThreatIntelEntry | None:
        if not address:
            return None
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        for entry in self.entries:
            if ip.version == entry.network.version and ip in entry.network:
                return entry
        return None
