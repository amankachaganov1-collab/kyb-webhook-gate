# kyb-webhook-gate

A business verification check is already rejected or expired. A delayed webhook replay delivers `Check.Approved`. Does your case flip to approved?

```
python demo.py
```

Python 3.11+, standard library only (`sqlite3`, `hmac`, `hashlib`), no API key.

## The idea

Asynchronous KYB webhooks arrive late, out of order, or replayed up to 30 days later. This gate enforces five rules before any event updates case status:

1. **Freshness & HMAC-SHA256** — verifies `timestamp.raw_body` with `hmac.compare_digest` inside a configurable replay window (default 300s).
2. **Idempotent deduplication** — stores processed `event_id` values in SQLite under `BEGIN IMMEDIATE`.
3. **Monotonic attempt & terminal locks** — within the same `attempt`, `REJECTED` and `EXPIRED` cannot be overwritten back to `APPROVED`, and out-of-order timestamps (timezone-aware UTC comparison) are ignored. Only a higher `attempt` can reopen a check.
4. **Fail-closed case aggregation (`RED` / `GRAY` / `GREEN`)** — empty required-check lists return `GRAY`, confirmed `REJECTED` always returns `RED` (never masked by incomplete checks), and any missing/pending/review/expired check holds the case in `GRAY`.
5. **Hash-chained transition log** — every event outcome is appended with the previous entry's SHA-256 hash.

## Limits

- Uses a single SQLite file; multi-node deployments need Postgres row locking / advisory locks.
- Expects ISO-8601 timestamps with explicit timezone offsets; naive timestamps are rejected on purpose.
- Someone with full write access to the SQLite file could rewrite the entire log; anchor the latest `entry_hash` externally to detect full rewrites.
- Does not verify document content itself (only webhook integrity and state aggregation).

## Tests

```
pip install pytest
python -m pytest -v
python break_it.py
```

`break_it.py` breaks the gate in 13 ways, one line at a time, to confirm the test suite catches every mutation.

Built with an AI coding agent. MIT license.
