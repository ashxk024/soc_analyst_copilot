"""SQLite persistence for AI results and cloud usage counters."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from soc_copilot.database import SqliteDatabase, utc_now


class AnalysisStore(SqliteDatabase):
    def save(
        self,
        target_type: str,
        target_id: str,
        provider: str,
        model: str,
        sanitized: bool,
        result: dict[str, Any],
    ) -> dict[str, Any]:
        created_at = utc_now()
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO ai_analyses (target_type, target_id, provider, model, sanitized, created_at, result)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (target_type, target_id, provider, model, int(sanitized), created_at,
                 json.dumps(result, default=str)),
            )
            analysis_id = cursor.lastrowid
        return {
            "id": analysis_id, "target_type": target_type, "target_id": target_id,
            "provider": provider, "model": model, "sanitized": sanitized,
            "created_at": created_at, "result": result,
        }

    def history(self, target_type: str, target_id: str, limit: int = 10) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM ai_analyses WHERE target_type = ? AND target_id = ? "
                "ORDER BY id DESC LIMIT ?",
                (target_type, target_id, limit),
            ).fetchall()
        return [
            {**dict(row), "sanitized": bool(row["sanitized"]), "result": json.loads(row["result"])}
            for row in rows
        ]

    def latest(self, target_type: str, target_id: str) -> dict[str, Any] | None:
        history = self.history(target_type, target_id, limit=1)
        return history[0] if history else None


class UsageTracker(SqliteDatabase):
    """Counts cloud requests per UTC day so a daily limit can be enforced."""

    @staticmethod
    def _today() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%d")

    def count_today(self, provider: str) -> int:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT requests FROM ai_usage WHERE day = ? AND provider = ?",
                (self._today(), provider),
            ).fetchone()
        return row[0] if row else 0

    def increment(self, provider: str) -> int:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO ai_usage (day, provider, requests) VALUES (?, ?, 1)
                ON CONFLICT(day, provider) DO UPDATE SET requests = requests + 1
                """,
                (self._today(), provider),
            )
        return self.count_today(provider)
