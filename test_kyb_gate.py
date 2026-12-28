import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from kyb_gate import KYBWebhookGate, compute_hmac_signature

SECRET = "test-secret-123"
NOW = 1_700_000_000


def _deliver(gate: KYBWebhookGate, event: dict, *, ts: int = NOW, now: int = NOW, secret: str = SECRET, sig: str | None = None):
    raw = json.dumps(event).encode("utf-8")
    actual_sig = compute_hmac_signature(secret, ts, raw) if sig is None else sig
    return gate.ingest_webhook(raw, actual_sig, ts, now_epoch=now)


@pytest.fixture()
def gate(tmp_path):
    return KYBWebhookGate(tmp_path / "kyb.db", SECRET, max_skew_seconds=300)


def test_valid_approved_makes_case_green(gate):
    r1 = _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "company", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"})
    r2 = _deliver(gate, {"event_id": "e2", "case_id": "c1", "check_id": "ubo1", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:01:00Z"})
    assert r1.accepted and r2.accepted
    v = gate.evaluate_case("c1", ["company", "ubo1"])
    assert v.verdict == "GREEN"


def test_invalid_signature_rejected(gate):
    r = _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "k", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"}, sig="deadbeef")
    assert not r.accepted
    assert r.outcome == "REJECTED_SIGNATURE"


def test_stale_timestamp_rejected(gate):
    r = _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "k", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"}, ts=NOW - 301, now=NOW)
    assert not r.accepted
    assert r.outcome == "REJECTED_TIMESTAMP"


def test_future_timestamp_rejected(gate):
    r = _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "k", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"}, ts=NOW + 301, now=NOW)
    assert not r.accepted
    assert r.outcome == "REJECTED_TIMESTAMP"


def test_duplicate_event_id_ignored(gate):
    ev = {"event_id": "e1", "case_id": "c1", "check_id": "company", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"}
    assert _deliver(gate, ev).outcome == "APPLIED"
    r2 = _deliver(gate, ev)
    assert not r2.accepted
    assert r2.outcome == "DUPLICATE"


def test_rejected_cannot_be_overwritten_by_newer_approved_same_attempt(gate):
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "ubo", "event_type": "Check.Rejected", "occurred_at": "2026-12-01T10:00:00Z"})
    r = _deliver(gate, {"event_id": "e2", "case_id": "c1", "check_id": "ubo", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:10:00Z"})
    assert not r.accepted
    assert r.outcome == "IGNORED_TERMINAL"
    assert gate.evaluate_case("c1", ["ubo"]).verdict == "RED"


def test_expired_cannot_be_overwritten_by_approved_same_attempt(gate):
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "doc", "event_type": "Check.Expired", "occurred_at": "2026-12-01T10:00:00Z"})
    r = _deliver(gate, {"event_id": "e2", "case_id": "c1", "check_id": "doc", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:05:00Z"})
    assert r.outcome == "IGNORED_TERMINAL"
    assert gate.evaluate_case("c1", ["doc"]).verdict == "GRAY"


def test_new_attempt_can_resolve_expired_check(gate):
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "doc", "event_type": "Check.Expired", "occurred_at": "2026-12-01T10:00:00Z", "attempt": 1})
    r = _deliver(gate, {"event_id": "e2", "case_id": "c1", "check_id": "doc", "event_type": "Check.Approved", "occurred_at": "2026-12-01T11:00:00Z", "attempt": 2})
    assert r.outcome == "APPLIED"
    assert gate.evaluate_case("c1", ["doc"]).verdict == "GREEN"


def test_older_attempt_ignored(gate):
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "doc", "event_type": "Check.Approved", "occurred_at": "2026-12-01T11:00:00Z", "attempt": 2})
    r = _deliver(gate, {"event_id": "e2", "case_id": "c1", "check_id": "doc", "event_type": "Check.Rejected", "occurred_at": "2026-12-01T12:00:00Z", "attempt": 1})
    assert r.outcome == "IGNORED_STALE"
    assert gate.evaluate_case("c1", ["doc"]).verdict == "GREEN"


def test_out_of_order_older_timestamp_ignored(gate):
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "ubo", "event_type": "Check.ReviewNeeded", "occurred_at": "2026-12-01T10:05:00Z"})
    r = _deliver(gate, {"event_id": "e2", "case_id": "c1", "check_id": "ubo", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:02:00Z"})
    assert r.outcome == "IGNORED_STALE"
    assert gate.evaluate_case("c1", ["ubo"]).verdict == "GRAY"


def test_timezone_offset_comparison_accurate(gate):
    # 12:00+02:00 == 10:00Z, which is earlier than 10:05Z
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "ubo", "event_type": "Check.ReviewNeeded", "occurred_at": "2026-12-01T10:05:00Z"})
    r = _deliver(gate, {"event_id": "e2", "case_id": "c1", "check_id": "ubo", "event_type": "Check.Approved", "occurred_at": "2026-12-01T12:00:00+02:00"})
    assert r.outcome == "IGNORED_STALE"


def test_same_timestamp_lower_rank_ignored(gate):
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "ubo", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:05:00Z"})
    r = _deliver(gate, {"event_id": "e2", "case_id": "c1", "check_id": "ubo", "event_type": "Check.ProcessingStarted", "occurred_at": "2026-12-01T10:05:00Z"})
    assert r.outcome == "IGNORED_STALE"
    assert gate.evaluate_case("c1", ["ubo"]).verdict == "GREEN"


def test_empty_required_checks_returns_gray(gate):
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "company", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"})
    assert gate.evaluate_case("c1", []).verdict == "GRAY"


def test_missing_required_check_returns_gray(gate):
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "company", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"})
    v = gate.evaluate_case("c1", ["company", "ubo1"])
    assert v.verdict == "GRAY"
    assert any("MISSING" in r for r in v.reasons)


def test_red_not_masked_by_incomplete_checks(gate):
    _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "company", "event_type": "Check.Rejected", "occurred_at": "2026-12-01T10:00:00Z"})
    v = gate.evaluate_case("c1", ["company", "ubo1", "ubo2"])
    assert v.verdict == "RED"
    assert any("REJECTED" in r for r in v.reasons)


def test_naive_timestamp_rejected(gate):
    r = _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "k", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00"})
    assert not r.accepted
    assert r.outcome == "INVALID_PAYLOAD"


def test_unknown_event_type_rejected(gate):
    r = _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "k", "event_type": "Check.Magic", "occurred_at": "2026-12-01T10:00:00Z"})
    assert r.outcome == "INVALID_PAYLOAD"


def test_invalid_attempt_rejected(gate):
    r = _deliver(gate, {"event_id": "e1", "case_id": "c1", "check_id": "k", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z", "attempt": 0})
    assert r.outcome == "INVALID_PAYLOAD"


def test_tampered_raw_body_fails_signature(gate):
    raw = json.dumps({"event_id": "e1", "case_id": "c1", "check_id": "k", "event_type": "Check.Rejected", "occurred_at": "2026-12-01T10:00:00Z"}).encode()
    sig = compute_hmac_signature(SECRET, NOW, raw)
    tampered = raw.replace(b"Rejected", b"Approved")
    r = gate.ingest_webhook(tampered, sig, NOW, now_epoch=NOW)
    assert r.outcome == "REJECTED_SIGNATURE"


def test_parallel_duplicate_deliveries_apply_once(gate):
    ev = {"event_id": "race-1", "case_id": "c1", "check_id": "company", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"}
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: _deliver(gate, ev), range(16)))
    applied = sum(1 for r in results if r.outcome == "APPLIED")
    dups = sum(1 for r in results if r.outcome == "DUPLICATE")
    assert applied == 1
    assert dups == 15
    assert gate.verify_log_chain() is True


def test_log_chain_detects_tampering(tmp_path):
    db = tmp_path / "kyb.db"
    g = KYBWebhookGate(db, SECRET)
    _deliver(g, {"event_id": "e1", "case_id": "c1", "check_id": "a", "event_type": "Check.Started", "occurred_at": "2026-12-01T10:00:00Z"})
    _deliver(g, {"event_id": "e2", "case_id": "c1", "check_id": "a", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:01:00Z"})
    assert g.verify_log_chain() is True
    conn = sqlite3.connect(db)
    conn.execute("UPDATE transition_log SET new_status='REJECTED' WHERE seq=1")
    conn.commit()
    conn.close()
    assert g.verify_log_chain() is False


def test_log_chain_detects_broken_prev_hash(tmp_path):
    import hashlib

    db = tmp_path / "kyb.db"
    g = KYBWebhookGate(db, SECRET)
    _deliver(g, {"event_id": "e1", "case_id": "c1", "check_id": "a", "event_type": "Check.Started", "occurred_at": "2026-12-01T10:00:00Z"})
    _deliver(g, {"event_id": "e2", "case_id": "c1", "check_id": "a", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:01:00Z"})
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    r = conn.execute("SELECT case_id, check_id, event_id, prev_status, new_status, outcome FROM transition_log WHERE seq=2").fetchone()
    payload = {
        "case_id": r["case_id"],
        "check_id": r["check_id"],
        "event_id": r["event_id"],
        "prev_status": r["prev_status"],
        "new_status": r["new_status"],
        "outcome": r["outcome"],
        "prev_hash": "BROKEN",
    }
    forged_hash = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    conn.execute("UPDATE transition_log SET prev_hash='BROKEN', entry_hash=? WHERE seq=2", (forged_hash,))
    conn.commit()
    conn.close()
    assert g.verify_log_chain() is False
