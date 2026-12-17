# Day 1–2 storage contract for joint review

The schema is based on sections 7.1–7.4 of [TRAPNET.md](../TRAPNET.md).
`database.db_manager.initialize_database(path=None)` creates or opens
schema version 1 and returns its resolved path. `connect_database(path=None)`
is a context manager for an existing database. Connections enable foreign
keys and a five-second busy timeout, with WAL enabled by initialization.
Connections use autocommit. Explicit transactions use SQL
`BEGIN`, `COMMIT` and `ROLLBACK`. The context manager closes the connection.

## Event and alert compatibility

- The fields from Haseeb's `NormalizedEvent` at `7142abf` map directly
  to the `events` columns. Session, source IP, protocol and sensor may
  be SQL NULL. A known session ID requires an existing `sessions` row.
- Writers will need to serialize UTC timestamps as fixed-width ISO 8601
  text with six fractional digits and a trailing `Z`, so lexical order
  matches time order. Serialize structured fields as strict JSON.
- Alert columns follow the specification's proposed JSON model. An alert
  can omit its session and source IP. When provided, the session must exist.
  The schema checks that severity agrees with the provisional score bands.
  Evidence is an object. Techniques and scoring reasons are arrays.
- Version 1 supports a single sensor per database for session identity
  and aggregates. Cowrie stores raw JSONL in its Docker volume. The
  intended worker input is
  `/cowrie/cowrie-git/var/log/cowrie/cowrie.json` on a read-only mount.
  For offline replay, use `data/samples/sample_events.jsonl`.

## Decisions before connecting the writer

- Agree on record identity across replay and rotation. Distinct records
  with identical text need distinct IDs. Agree on how the checkpoint
  identifies the stream generation and what a committed position means.
- Define per-event allowlists and safe diagnostics before persisting real
  records. Agree on strict type handling and how known session context
  supplies optional values.
- Agree on the shared model location, alert rules for nullable fields and
  evidence, and a transaction that commits event, session, profile, alert
  and checkpoint updates together. The schema checks JSON shape and score
  ranges. The writer will need to validate evidence references.
