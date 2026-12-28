"""Run: python demo.py"""
import json
import tempfile
from pathlib import Path

from kyb_gate import KYBWebhookGate, compute_hmac_signature


def _send(gate: KYBWebhookGate, secret: str, event: dict, ts: int = 1_700_000_000, sig_override: str | None = None):
    raw = json.dumps(event).encode("utf-8")
    sig = sig_override if sig_override is not None else compute_hmac_signature(secret, ts, raw)
    return gate.ingest_webhook(raw, sig, ts, now_epoch=1_700_000_010)


def main() -> None:
    secret = "demo-webhook-secret"
    with tempfile.TemporaryDirectory() as tmp:
        gate = KYBWebhookGate(Path(tmp) / "kyb.db", secret)
        events = [
            ("company approved", {"event_id": "e1", "case_id": "C-10", "check_id": "company", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"}),
            ("UBO #1 approved", {"event_id": "e2", "case_id": "C-10", "check_id": "ubo_1", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:01:00Z"}),
            ("UBO #2 rejected", {"event_id": "e3", "case_id": "C-10", "check_id": "ubo_2", "event_type": "Check.Rejected", "occurred_at": "2026-12-01T10:02:00Z"}),
            ("replayed APPROVED", {"event_id": "e4", "case_id": "C-10", "check_id": "ubo_2", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:05:00Z"}),
            ("duplicate event_id", {"event_id": "e1", "case_id": "C-10", "check_id": "company", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"}),
            ("late C-11 approved", {"event_id": "e5", "case_id": "C-11", "check_id": "company", "event_type": "Check.Approved", "occurred_at": "2026-12-01T10:00:00Z"}),
            ("C-11 UBO review", {"event_id": "e6", "case_id": "C-11", "check_id": "ubo_1", "event_type": "Check.ReviewNeeded", "occurred_at": "2026-12-01T10:01:00Z"}),
            ("C-11 UBO old start", {"event_id": "e7", "case_id": "C-11", "check_id": "ubo_1", "event_type": "Check.Started", "occurred_at": "2026-12-01T09:59:00Z"}),
        ]

        print(f"{'step':<22} {'outcome':<18} {'state':<14} detail")
        print("-" * 92)
        for label, payload in events:
            res = _send(gate, secret, payload)
            print(f"{label:<22} {res.outcome:<18} {str(res.new_status):<14} {res.detail}")

        v10 = gate.evaluate_case("C-10", ["company", "ubo_1", "ubo_2"])
        v11 = gate.evaluate_case("C-11", ["company", "ubo_1"])
        v_empty = gate.evaluate_case("C-10", [])

        print("-" * 92)
        print(f"Case C-10 verdict: {v10.verdict}  {v10.reasons}")
        print(f"Case C-11 verdict: {v11.verdict}  {v11.reasons}")
        print(f"Empty req verdict: {v_empty.verdict}  {v_empty.reasons}")
        print(f"Transition log hash chain intact: {gate.verify_log_chain()}")


if __name__ == "__main__":
    main()
