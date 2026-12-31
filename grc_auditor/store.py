"""Stage 7: immutable run persistence (SQLite + on-disk artifacts).

Each run appends three rows-sets - runs, hosts, findings - and never mutates a
prior run. Raw OpenSCAP artifacts live alongside under runs/<run_id>/<ip>/.
History feeds history.RunHistory, which picks drift baselines and trend points.

Schema (the third shared contract):
  runs(run_id PK, started_at, finished_at, scope, config_hash, dry_run)
  hosts(id PK, run_id FK, ip, hostname, os_guess, is_ubuntu, ubuntu_version,
        credential_group, status, detail, profile_id, benchmark_version,
        passed, failed, error, not_applicable, not_checked, other, score,
        arf_path, html_path)
  findings(id PK, host_id FK, rule_id, result, severity, title)
"""

from __future__ import annotations

import json
import os
import sqlite3
import urllib.parse
from dataclasses import dataclass
from typing import Optional

from .logging_setup import get_logger
from .models import HostRecord, HostStatus, RunRecord, RuleResult, ScanResult

log = get_logger()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id       TEXT PRIMARY KEY,
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    scope        TEXT,
    config_hash  TEXT
);
CREATE TABLE IF NOT EXISTS hosts (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id            TEXT NOT NULL REFERENCES runs(run_id),
    ip                TEXT NOT NULL,
    hostname          TEXT,
    os_guess          TEXT,
    is_ubuntu         INTEGER,
    ubuntu_version    TEXT,
    credential_group  TEXT,
    status            TEXT NOT NULL,
    detail            TEXT,
    profile_id        TEXT,
    benchmark_version TEXT,
    passed            INTEGER,
    failed            INTEGER,
    error             INTEGER,
    not_applicable    INTEGER,
    not_checked       INTEGER,
    other             INTEGER,
    score             REAL,
    arf_path          TEXT,
    html_path         TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id   INTEGER NOT NULL REFERENCES hosts(id),
    rule_id   TEXT NOT NULL,
    result    TEXT NOT NULL,
    severity  TEXT,
    title     TEXT
);
CREATE INDEX IF NOT EXISTS idx_hosts_run ON hosts(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(host_id);
"""


@dataclass(frozen=True)
class RunSummary:
    """The persisted facts about one run that run history needs, without its
    hosts or findings. ``dry_run`` is the raw ``runs.dry_run`` marker (None
    for rows written before the marker existed); ``discovered_hosts`` counts host rows
    still in ``HostStatus.DISCOVERED``. ``scanned``, ``passed`` and
    ``evaluated`` sum over SCANNED hosts only, the same inputs as
    ``RunRecord.fleet_pass_rate``."""

    run_id: str
    started_at: str
    finished: bool
    config_hash: Optional[str]
    dry_run: Optional[bool]
    discovered_hosts: int
    scanned: int
    passed: int
    evaluated: int


class Store:
    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.db_path = os.path.join(output_dir, "history.db")
        self.artifacts_root = os.path.join(output_dir, "runs")
        os.makedirs(self.artifacts_root, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._ensure_columns()
        self._conn.commit()

    # Columns added after the original schema. Forward-safe migration so an
    # existing history.db gains them without being recreated.
    _HOST_COLUMNS_ADDED = {"not_checked": "INTEGER", "other": "INTEGER"}
    # dry_run: explicit marker, nullable so a pre-existing runs row
    # loads as NULL ("unknown, infer structurally") rather than erroring.
    _RUN_COLUMNS_ADDED = {"dry_run": "INTEGER"}

    def _ensure_columns(self):
        existing = {row["name"] for row in
                    self._conn.execute("PRAGMA table_info(hosts)").fetchall()}
        for col, decl in self._HOST_COLUMNS_ADDED.items():
            if col not in existing:
                self._conn.execute(f"ALTER TABLE hosts ADD COLUMN {col} {decl}")
        existing_run_cols = {row["name"] for row in
                             self._conn.execute("PRAGMA table_info(runs)").fetchall()}
        for col, decl in self._RUN_COLUMNS_ADDED.items():
            if col not in existing_run_cols:
                self._conn.execute(f"ALTER TABLE runs ADD COLUMN {col} {decl}")

    @classmethod
    def open_existing(cls, output_dir: str) -> Optional["Store"]:
        """Open output_dir's history.db read-only, or return None when it has
        none. Creates no directory, database or runs/ dir, so a read-only
        command run in the wrong place leaves nothing behind."""
        db_path = os.path.join(output_dir, "history.db")
        if not os.path.isfile(db_path):
            return None
        store = cls.__new__(cls)
        store.output_dir = output_dir
        store.db_path = db_path
        store.artifacts_root = os.path.join(output_dir, "runs")
        uri = "file:" + urllib.parse.quote(os.path.abspath(db_path)) + "?mode=ro"
        store._conn = sqlite3.connect(uri, uri=True)
        store._conn.row_factory = sqlite3.Row
        return store

    def close(self):
        self._conn.close()

    # -- write -------------------------------------------------------------
    def begin_run(self, run: RunRecord):
        """Insert the run row (``finished_at`` may be NULL) BEFORE hosts are
        processed, so an interrupted run leaves a visibly-incomplete record in
        history rather than orphaned on-disk evidence with no row at all.

        Idempotent: any hosts/findings already recorded for this run_id are
        cleared first, so re-running (a resumed or retried run reusing the id)
        cannot double-insert. With a collision-resistant run id this is
        belt-and-suspenders, but it keeps begin_run safe to call twice."""
        self._conn.execute(
            "DELETE FROM findings WHERE host_id IN "
            "(SELECT id FROM hosts WHERE run_id = ?)", (run.run_id,))
        self._conn.execute("DELETE FROM hosts WHERE run_id = ?", (run.run_id,))
        self._conn.execute(
            "INSERT OR REPLACE INTO runs(run_id, started_at, finished_at, scope, "
            "config_hash, dry_run) VALUES (?,?,?,?,?,?)",
            (run.run_id, run.started_at, run.finished_at,
             json.dumps(run.scope), run.config_hash,
             None if run.dry_run is None else int(run.dry_run)),
        )
        self._conn.commit()

    def save_host(self, run_id: str, h: HostRecord):
        """Persist one host (and its findings) immediately, so partial results
        survive a crash partway through a fleet run."""
        cur = self._conn.cursor()
        s = h.scan
        cur.execute(
            "INSERT INTO hosts(run_id, ip, hostname, os_guess, is_ubuntu, "
            "ubuntu_version, credential_group, status, detail, profile_id, "
            "benchmark_version, passed, failed, error, not_applicable, "
            "not_checked, other, score, "
            "arf_path, html_path) VALUES "
            "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                run_id, h.ip, h.hostname, h.os_guess, int(h.is_ubuntu),
                h.ubuntu_version, h.credential_group, h.status.value, h.detail,
                s.profile_id if s else None,
                s.benchmark_version if s else None,
                s.passed if s else None,
                s.failed if s else None,
                s.error if s else None,
                s.not_applicable if s else None,
                s.not_checked if s else None,
                s.other if s else None,
                s.score if s else None,
                s.arf_path if s else None,
                s.html_path if s else None,
            ),
        )
        host_id = cur.lastrowid
        if s:
            cur.executemany(
                "INSERT INTO findings(host_id, rule_id, result, severity, title) "
                "VALUES (?,?,?,?,?)",
                [(host_id, fr.rule_id, fr.result, fr.severity, fr.title)
                 for fr in s.failed_rules],
            )
        self._conn.commit()

    def finish_run(self, run_id: str, finished_at: Optional[str]):
        """Stamp the run complete once every host has been persisted."""
        self._conn.execute(
            "UPDATE runs SET finished_at = ? WHERE run_id = ?",
            (finished_at, run_id),
        )
        self._conn.commit()

    def save_run(self, run: RunRecord):
        """Persist a whole run at once (begin -> per-host -> finish). Convenience
        for callers/tests that build the full RunRecord before persisting."""
        self.begin_run(run)
        for h in run.hosts:
            self.save_host(run.run_id, h)
        self.finish_run(run.run_id, run.finished_at)
        log.info("store: persisted run %s (%d hosts)", run.run_id, len(run.hosts))

    # -- read --------------------------------------------------------------
    def list_runs(self, limit: int = 50) -> list[dict]:
        cur = self._conn.execute(
            "SELECT run_id, started_at, finished_at, scope, config_hash "
            "FROM runs ORDER BY run_id DESC LIMIT ?", (limit,),
        )
        return [dict(r) for r in cur.fetchall()]

    def run_summaries(self) -> list[RunSummary]:
        """One row per persisted run, newest first, with the raw facts
        ``history.RunHistory`` needs to decide which runs are comparable and
        to chart them. The store applies no comparability rule here: no
        finished, dry-run or config_hash filter. Those rules live in
        ``history.py``, in one place."""
        cur = self._conn.execute(
            "SELECT runs.run_id, runs.started_at, runs.finished_at, "
            "runs.config_hash, runs.dry_run, "
            "COALESCE(SUM(hosts.status = ?), 0) AS discovered_hosts, "
            "COALESCE(SUM(hosts.status = ?), 0) AS scanned, "
            "COALESCE(SUM(CASE WHEN hosts.status = ? THEN hosts.passed END), 0) "
            "AS passed, "
            "COALESCE(SUM(CASE WHEN hosts.status = ? THEN "
            "COALESCE(hosts.passed, 0) + COALESCE(hosts.failed, 0) "
            "+ COALESCE(hosts.error, 0) END), 0) AS evaluated "
            "FROM runs LEFT JOIN hosts ON hosts.run_id = runs.run_id "
            "GROUP BY runs.run_id ORDER BY runs.run_id DESC",
            (HostStatus.DISCOVERED.value, HostStatus.SCANNED.value,
             HostStatus.SCANNED.value, HostStatus.SCANNED.value),
        )
        return [
            RunSummary(
                run_id=r["run_id"], started_at=r["started_at"],
                finished=r["finished_at"] is not None,
                config_hash=r["config_hash"],
                dry_run=None if r["dry_run"] is None else bool(r["dry_run"]),
                discovered_hosts=r["discovered_hosts"],
                scanned=r["scanned"], passed=r["passed"],
                evaluated=r["evaluated"],
            )
            for r in cur.fetchall()
        ]

    def load_run(self, run_id: str) -> Optional[RunRecord]:
        run_row = self._conn.execute(
            "SELECT * FROM runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        if not run_row:
            return None
        dry_run_val = run_row["dry_run"]
        run = RunRecord(
            run_id=run_row["run_id"],
            started_at=run_row["started_at"],
            finished_at=run_row["finished_at"],
            scope=json.loads(run_row["scope"] or "[]"),
            config_hash=run_row["config_hash"],
            dry_run=None if dry_run_val is None else bool(dry_run_val),
        )
        host_rows = self._conn.execute(
            "SELECT * FROM hosts WHERE run_id = ? ORDER BY ip", (run_id,)
        ).fetchall()
        for hr in host_rows:
            host = HostRecord(
                ip=hr["ip"], hostname=hr["hostname"], os_guess=hr["os_guess"],
                is_ubuntu=bool(hr["is_ubuntu"]), ubuntu_version=hr["ubuntu_version"],
                credential_group=hr["credential_group"],
                status=HostStatus(hr["status"]), detail=hr["detail"],
            )
            # A scan below the 50% floor ends scan_error with its counts stored.
            if hr["status"] == HostStatus.SCANNED.value or hr["passed"] is not None:
                findings = self._conn.execute(
                    "SELECT rule_id, result, severity, title FROM findings "
                    "WHERE host_id = ?", (hr["id"],)
                ).fetchall()
                host.scan = ScanResult(
                    profile_id=hr["profile_id"] or "",
                    datastream="",
                    benchmark_version=hr["benchmark_version"],
                    passed=hr["passed"] or 0,
                    failed=hr["failed"] or 0,
                    error=hr["error"] or 0,
                    not_applicable=hr["not_applicable"] or 0,
                    # Preserve NULL-vs-0 faithfully: rows written before the
                    # not_checked/other migration hold NULL, and coercing that to 0
                    # would fabricate full coverage and inflate assessment_confidence
                    # on an old low-privilege scan. Loading NULL as None makes
                    # confidence report honestly as "unknown" instead.
                    not_checked=hr["not_checked"],
                    other=hr["other"],
                    score=hr["score"],
                    failed_rules=[RuleResult(f["rule_id"], f["result"],
                                             f["severity"], f["title"])
                                  for f in findings],
                    arf_path=hr["arf_path"], html_path=hr["html_path"],
                )
            run.hosts.append(host)
        return run
