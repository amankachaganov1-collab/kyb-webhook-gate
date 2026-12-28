"""Monotonic KYB webhook verifier, state machine, and fail-closed case aggregator.

Pure Python 3.11+ standard library (sqlite3 + hmac + hashlib). No API keys.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Normalized check statuses.
ALLOWED_STATUSES = frozenset({"STARTED", "PROCESSING", "REVIEW_NEEDED", "APPROVED", "REJECTED", "EXPIRED"})
TERMINAL_NEGATIVE = frozenset({"REJECTED", "EXPIRED"})

# Rank used only for same-timestamp or missing-timestamp monotonic fallback.
_STATUS_RANK = {
    "STARTED": 1,
    "PROCESSING": 2,
    "REVIEW_NEEDED": 3,
    "APPROVED": 4,
    "EXPIRED": 5,
    "REJECTED": 6,
}

# Mapping from common webhook event names to internal check states.
EVENT_TO_STATUS = {
    "Check.Started": "STARTED",
    "Check.ProcessingStarted": "PROCESSING",
    "Check.ReviewNeeded": "REVIEW_NEEDED",
    "Check.Approved": "APPROVED",
    "Check.Rejected": "REJECTED",
    "Check.Expired": "EXPIRED",
}


@dataclass(frozen=True)
class IngestResult:
    accepted: bool
    outcome: str  # APPLIED | DUPLICATE | IGNORED_STALE | IGNORED_TERMINAL | REJECTED_SIGNATURE | REJECTED_TIMESTAMP | INVALID_PAYLOAD
    case_id: str | None
    check_id: str | None
    new_status: str | None
    detail: str


@dataclass(frozen=True)
class CaseVerdict:
    case_id: str
    verdict: str  # RED | GRAY | GREEN
    reasons: tuple[str, ...]
    check_states: dict[str, str]


def parse_iso_utc(ts: str) -> datetime:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        raise ValueError("timestamp must include timezone offset")
    return dt.astimezone(timezone.utc)


def compute_hmac_signature(secret: str, timestamp: int, raw_body: bytes) -> str:
    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    return hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


class KYBWebhookGate:
    """Thread-safe SQLite webhook gate protecting KYB cases against replays and races."""

    def __init__(
        self,
        db_path: str | Path,
        webhook_secret: str,
        *,
        max_skew_seconds: int = 300,
    ) -> None:
        if not webhook_secret:
            raise ValueError("webhook_secret is required")
        self._db_path = str(db_path)
        self._secret = webhook_secret
        self._max_skew = max_skew_seconds
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS webhook_events (
                        event_id TEXT PRIMARY KEY,
                        case_id TEXT NOT NULL,
                        check_id TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        occurred_at TEXT NOT NULL,
                        payload_sha256 TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS check_states (
                        case_id TEXT NOT NULL,
                        check_id TEXT NOT NULL,
                        attempt INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        occurred_at TEXT NOT NULL,
                        last_event_id TEXT NOT NULL,
                        PRIMARY KEY (case_id, check_id)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS transition_log (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_id TEXT NOT NULL,
                        check_id TEXT NOT NULL,
                        event_id TEXT NOT NULL,
                        prev_status TEXT,
                        new_status TEXT,
                        outcome TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    )
                    """
                )
                conn.execute("COMMIT")
            finally:
                conn.close()

    def _append_log(
        self,
        conn: sqlite3.Connection,
        *,
        case_id: str,
        check_id: str,
        event_id: str,
        prev_status: str | None,
        new_status: str | None,
        outcome: str,
    ) -> None:
        row = conn.execute("SELECT entry_hash FROM transition_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row["entry_hash"] if row else "GENESIS"
        payload = {
            "case_id": case_id,
            "check_id": check_id,
            "event_id": event_id,
            "prev_status": prev_status,
            "new_status": new_status,
            "outcome": outcome,
            "prev_hash": prev_hash,
        }
        entry_hash = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        ).hexdigest()
        conn.execute(
            """
            INSERT INTO transition_log (case_id, check_id, event_id, prev_status, new_status, outcome, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (case_id, check_id, event_id, prev_status, new_status, outcome, prev_hash, entry_hash),
        )

    def ingest_webhook(
        self,
        raw_body: bytes,
        signature: str,
        timestamp: int,
        *,
        now_epoch: int | None = None,
    ) -> IngestResult:
        now = int(time.time()) if now_epoch is None else now_epoch

        # 1. Timestamp freshness window.
        if abs(now - int(timestamp)) > self._max_skew:
            return IngestResult(False, "REJECTED_TIMESTAMP", None, None, None, "webhook timestamp outside freshness window")

        # 2. Constant-time HMAC-SHA256 verification over raw bytes.
        expected_sig = compute_hmac_signature(self._secret, int(timestamp), raw_body)
        if not hmac.compare_digest(expected_sig, signature.strip().lower()):
            return IngestResult(False, "REJECTED_SIGNATURE", None, None, None, "invalid HMAC-SHA256 signature")

        # 3. Parse and validate schema.
        try:
            data: dict[str, Any] = json.loads(raw_body.decode("utf-8"))
            event_id = str(data["event_id"]).strip()
            case_id = str(data["case_id"]).strip()
            check_id = str(data["check_id"]).strip()
            event_type = str(data["event_type"]).strip()
            occurred_at_raw = str(data["occurred_at"]).strip()
            attempt = int(data.get("attempt", 1))
            occurred_dt = parse_iso_utc(occurred_at_raw)
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            return IngestResult(False, "INVALID_PAYLOAD", None, None, None, f"malformed payload: {exc}")

        if not event_id or not case_id or not check_id or attempt < 1:
            return IngestResult(False, "INVALID_PAYLOAD", case_id or None, check_id or None, None, "empty identifiers or invalid attempt")

        target_status = EVENT_TO_STATUS.get(event_type)
        if target_status not in ALLOWED_STATUSES:
            return IngestResult(False, "INVALID_PAYLOAD", case_id, check_id, None, f"unknown event_type '{event_type}'")

        payload_sha = hashlib.sha256(raw_body).hexdigest()
        normalized_ts = occurred_dt.isoformat()

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")

                # 4. Idempotent dedup by event_id.
                dup = conn.execute("SELECT outcome FROM webhook_events WHERE event_id=?", (event_id,)).fetchone()
                if dup is not None:
                    conn.execute("COMMIT")
                    return IngestResult(False, "DUPLICATE", case_id, check_id, None, f"event_id '{event_id}' already processed")

                current = conn.execute(
                    "SELECT attempt, status, occurred_at FROM check_states WHERE case_id=? AND check_id=?",
                    (case_id, check_id),
                ).fetchone()

                outcome = "APPLIED"
                detail = f"transitioned to {target_status} (attempt {attempt})"
                applied_status: str | None = target_status

                if current is not None:
                    cur_attempt = int(current["attempt"])
                    cur_status = str(current["status"])
                    cur_dt = parse_iso_utc(str(current["occurred_at"]))

                    if attempt < cur_attempt:
                        outcome = "IGNORED_STALE"
                        applied_status = cur_status
                        detail = f"attempt {attempt} < current attempt {cur_attempt}"
                    elif attempt == cur_attempt:
                        if cur_status in TERMINAL_NEGATIVE and target_status != cur_status:
                            outcome = "IGNORED_TERMINAL"
                            applied_status = cur_status
                            detail = f"terminal {cur_status} cannot be overwritten by {target_status} in attempt {attempt}"
                        elif occurred_dt < cur_dt:
                            outcome = "IGNORED_STALE"
                            applied_status = cur_status
                            detail = f"out-of-order timestamp {normalized_ts} < {current['occurred_at']}"
                        elif occurred_dt == cur_dt and _STATUS_RANK[target_status] < _STATUS_RANK[cur_status]:
                            outcome = "IGNORED_STALE"
                            applied_status = cur_status
                            detail = f"lower rank {target_status} < {cur_status} at same timestamp"
                    # If attempt > cur_attempt, a brand new explicit verification attempt starts cleanly.

                conn.execute(
                    """
                    INSERT INTO webhook_events (event_id, case_id, check_id, event_type, outcome, occurred_at, payload_sha256)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (event_id, case_id, check_id, event_type, outcome, normalized_ts, payload_sha),
                )

                prev_status = str(current["status"]) if current else None
                if outcome == "APPLIED":
                    conn.execute(
                        """
                        INSERT INTO check_states (case_id, check_id, attempt, status, occurred_at, last_event_id)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(case_id, check_id) DO UPDATE SET
                            attempt=excluded.attempt,
                            status=excluded.status,
                            occurred_at=excluded.occurred_at,
                            last_event_id=excluded.last_event_id
                        """,
                        (case_id, check_id, attempt, target_status, normalized_ts, event_id),
                    )

                self._append_log(
                    conn,
                    case_id=case_id,
                    check_id=check_id,
                    event_id=event_id,
                    prev_status=prev_status,
                    new_status=applied_status,
                    outcome=outcome,
                )
                conn.execute("COMMIT")
                return IngestResult(outcome == "APPLIED", outcome, case_id, check_id, applied_status, detail)
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def evaluate_case(self, case_id: str, required_checks: list[str] | tuple[str, ...]) -> CaseVerdict:
        """Fail-closed KYB case aggregation: empty required list -> GRAY, RED beats GRAY."""
        req = [c.strip() for c in required_checks if c.strip()]
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT check_id, status FROM check_states WHERE case_id=?",
                    (case_id,),
                ).fetchall()
            finally:
                conn.close()

        states = {str(r["check_id"]): str(r["status"]) for r in rows}

        if not req:
            return CaseVerdict(case_id, "GRAY", ("no required checks configured",), states)

        # RED always wins precedence even if other checks are incomplete.
        rejected = sorted(cid for cid, st in states.items() if st == "REJECTED")
        if rejected:
            reasons = [f"check '{cid}' is REJECTED" for cid in rejected]
            pending = sorted(cid for cid in req if states.get(cid) != "APPROVED" and states.get(cid) != "REJECTED")
            reasons.extend(f"check '{cid}' is {states.get(cid, 'MISSING')}" for cid in pending)
            return CaseVerdict(case_id, "RED", tuple(reasons), states)

        # Missing or non-APPROVED required checks hold the case in GRAY.
        gaps = []
        for cid in req:
            st = states.get(cid)
            if st != "APPROVED":
                gaps.append(f"check '{cid}' is {st or 'MISSING'}")
        if gaps:
            return CaseVerdict(case_id, "GRAY", tuple(gaps), states)

        return CaseVerdict(case_id, "GREEN", ("all required checks APPROVED",), states)

    def verify_log_chain(self) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT case_id, check_id, event_id, prev_status, new_status, outcome, prev_hash, entry_hash FROM transition_log ORDER BY seq ASC"
                ).fetchall()
            finally:
                conn.close()
        prev = "GENESIS"
        for r in rows:
            if r["prev_hash"] != prev:
                return False
            payload = {
                "case_id": r["case_id"],
                "check_id": r["check_id"],
                "event_id": r["event_id"],
                "prev_status": r["prev_status"],
                "new_status": r["new_status"],
                "outcome": r["outcome"],
                "prev_hash": r["prev_hash"],
            }
            recomputed = hashlib.sha256(
                json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            ).hexdigest()
            if recomputed != r["entry_hash"]:
                return False
            prev = r["entry_hash"]
        return True
