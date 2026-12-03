"""SQLite persistence and drift detection.

Every collection run is written into one database so an operator can answer
questions a single scan cannot: what changed since last week, which hosts are
persistently failing a control, and when a finding first appeared.
"""

from __future__ import annotations

import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

from .models import SEVERITIES, AuditResult, Finding, utc_now

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname     TEXT    NOT NULL,
    scanned_at   TEXT    NOT NULL,
    tool_version TEXT    NOT NULL DEFAULT '',
    worst        TEXT    NOT NULL DEFAULT 'none',
    inventory    TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    hostname    TEXT    NOT NULL,
    fingerprint TEXT    NOT NULL,
    rule_id     TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    subject     TEXT    NOT NULL DEFAULT '',
    detail      TEXT    NOT NULL DEFAULT '',
    first_seen  TEXT    NOT NULL,
    last_seen   TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_host ON scans(hostname, scanned_at);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(hostname, fingerprint);
"""


class Store:
    """A thin, explicit wrapper around the audit database."""

    def __init__(self, path: str) -> None:
        self.path = path
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.connection = sqlite3.connect(path)
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(SCHEMA)
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    # -- writes ------------------------------------------------------------ #

    def record(self, result: AuditResult) -> int:
        """Persist one scan and its findings; returns the scan id."""
        cursor = self.connection.cursor()
        cursor.execute(
            "INSERT INTO scans (hostname, scanned_at, tool_version, worst, inventory)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                result.host,
                result.generated_at,
                result.tool_version,
                result.worst_severity,
                json.dumps(result.inventory.to_dict(), sort_keys=True),
            ),
        )
        scan_id = int(cursor.lastrowid or 0)

        seen = {
            row["fingerprint"]: row["first_seen"]
            for row in self.connection.execute(
                "SELECT fingerprint, MIN(first_seen) AS first_seen FROM findings"
                " WHERE hostname = ? GROUP BY fingerprint",
                (result.host,),
            )
        }
        for finding in result.findings:
            cursor.execute(
                "INSERT INTO findings (scan_id, hostname, fingerprint, rule_id, severity,"
                " subject, detail, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    finding.host,
                    finding.fingerprint,
                    finding.rule_id,
                    finding.severity,
                    finding.subject,
                    finding.detail,
                    seen.get(finding.fingerprint, result.generated_at),
                    result.generated_at,
                ),
            )
        self.connection.commit()
        return scan_id

    # -- reads ------------------------------------------------------------- #

    def latest(self, hostname: Optional[str] = None) -> Optional[AuditResult]:
        """The most recent scan, optionally for one host."""
        query = "SELECT * FROM scans"
        params: tuple = ()
        if hostname:
            query += " WHERE hostname = ?"
            params = (hostname,)
        query += " ORDER BY id DESC LIMIT 1"
        row = self.connection.execute(query, params).fetchone()
        return self._to_result(row) if row else None

    def latest_scan_id(self, hostname: Optional[str] = None) -> int:
        """Row id of the most recent scan, or 0 when the database is empty."""
        query = "SELECT MAX(id) AS id FROM scans"
        params: tuple = ()
        if hostname:
            query = "SELECT MAX(id) AS id FROM scans WHERE hostname = ?"
            params = (hostname,)
        row = self.connection.execute(query, params).fetchone()
        return int(row["id"]) if row and row["id"] is not None else 0

    def history(self, hostname: str, limit: int = 30) -> List[Dict[str, Any]]:
        """Recent scans for a host with per-severity finding counts."""
        rows = self.connection.execute(
            "SELECT id, scanned_at, worst FROM scans WHERE hostname = ?"
            " ORDER BY id DESC LIMIT ?",
            (hostname, limit),
        ).fetchall()
        history: List[Dict[str, Any]] = []
        for row in rows:
            counts = {severity: 0 for severity in SEVERITIES}
            for item in self.connection.execute(
                "SELECT severity, COUNT(*) AS n FROM findings WHERE scan_id = ?"
                " GROUP BY severity",
                (row["id"],),
            ):
                if item["severity"] in counts:
                    counts[item["severity"]] = int(item["n"])
            history.append(
                {
                    "scan_id": row["id"],
                    "scanned_at": row["scanned_at"],
                    "worst": row["worst"],
                    "counts": counts,
                }
            )
        return history

    def previous(self, hostname: str, before_scan_id: int) -> Optional[AuditResult]:
        row = self.connection.execute(
            "SELECT * FROM scans WHERE hostname = ? AND id < ? ORDER BY id DESC LIMIT 1",
            (hostname, before_scan_id),
        ).fetchone()
        return self._to_result(row) if row else None

    def hosts(self) -> List[Dict[str, Any]]:
        """One summary row per audited host, from its latest scan."""
        rows = self.connection.execute(
            "SELECT hostname, MAX(id) AS id FROM scans GROUP BY hostname ORDER BY hostname"
        ).fetchall()
        summaries: List[Dict[str, Any]] = []
        for row in rows:
            scan = self.connection.execute(
                "SELECT * FROM scans WHERE id = ?", (row["id"],)
            ).fetchone()
            if scan is None:
                continue
            result = self._to_result(scan)
            summaries.append(
                {
                    "hostname": result.host,
                    "last_scan": result.generated_at,
                    "worst": result.worst_severity,
                    "counts": result.counts(),
                    "finding_count": len(result.findings),
                }
            )
        return summaries

    def _to_result(self, row: sqlite3.Row) -> AuditResult:
        payload = []
        for item in self.connection.execute(
            "SELECT * FROM findings WHERE scan_id = ?", (row["id"],)
        ):
            payload.append(
                {
                    "rule_id": item["rule_id"],
                    "severity": item["severity"],
                    "host": item["hostname"],
                    "subject": item["subject"],
                    "detail": item["detail"],
                    "title": item["rule_id"],
                }
            )
        return AuditResult.from_dict(
            {
                "host": row["hostname"],
                "generated_at": row["scanned_at"],
                "tool_version": row["tool_version"],
                "inventory": json.loads(row["inventory"]),
                "findings": payload,
            }
        )


def diff(previous: Optional[AuditResult], current: AuditResult) -> Dict[str, List[Dict[str, str]]]:
    """Compare two scans of one host and classify every finding."""
    old = {finding.fingerprint: finding for finding in (previous.findings if previous else [])}
    new = {finding.fingerprint: finding for finding in current.findings}
    added = [new[key].to_dict() for key in sorted(new) if key not in old]
    resolved = [old[key].to_dict() for key in sorted(old) if key not in new]
    unchanged = [new[key].to_dict() for key in sorted(new) if key in old]
    return {"new": added, "resolved": resolved, "unchanged": unchanged}
