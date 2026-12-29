# SQLite storage contract

The schema is based on sections 7.1–7.4 of [TRAPNET.md](../TRAPNET.md).
`database.db_manager.initialize_database(path=None)` creates or opens
schema version 1 and returns its resolved path. `connect_database(path=None)`
is a context manager for an existing database. Connections enable foreign
keys and a five-second busy timeout, with WAL enabled by initialization.
Connections use autocommit. The context manager closes the connection.
Pass `read_only=True` for consumers such as the dashboard. Use
`write_transaction(path=None)` for a batch that must commit atomically.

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

## Day 3–4 API

Initialize once with `initialize_database(path)` before opening readers or
writers. All functions from `database.repository` take the open SQLite
connection as their first argument. Timestamp inputs accept timezone-aware
`datetime` values or ISO 8601 strings with an offset. Write functions emit
fixed-width UTC strings and strict JSON where the schema expects JSON.

| Function | Inputs and return value |
| --- | --- |
| `insert_event(db, event)` | Mapping with the normalized event fields and sanitized `event_data` object. An optional field may be omitted. Returns whether the ID was newly inserted |
| `insert_alert(db, alert)` | Mapping shaped like the specification's alert, with structured evidence, techniques and reasons. Only session and source IP are optional. Returns whether the ID was newly inserted |
| `update_alert(db, alert)` | Complete alert mapping for an existing ID. Returns `False` if the ID is missing |
| `update_session(db, session_id, **fields)` | Creates or updates a session. Accepts sensor ID, source IP, protocol, start time, end time and status. Missing values preserve stored values. Keeps the earliest start and latest end. Returns `None` |
| `update_source_profile(db, source_ip, **fields)` | Replaces a snapshot with first and last seen, event and session totals, and an activity statistics mapping. Returns `None` |
| `get_source_profile(db, source_ip)` | Returns a decoded dictionary or `None` |
| `query_events`, `query_alerts`, `query_sessions` | Return decoded dictionaries newest first, with an inclusive `start`, exclusive `end` and exact `source_ip`. Events accept `event_type`; alerts accept `severity`, `attack_type`, `min_score` and `max_score`. Both accept `session_id`. Session date bounds apply to start time. The default limit is 100 and the maximum is 1,000 |
| `dashboard_analytics(db, **filters)` | Returns full matching event and alert counts and grouped chart data. Date/IP/session filters are shared. Event type applies to events; category, severity and score apply to alerts |
| `data_freshness(db)` | Returns the latest stored event and alert timestamps |
| `alert_context(db, alert)` | Returns exact evidence-event matches (accepts `event_ids` and `event_id`), missing IDs, associated session metadata and up to 100 chronological session events |
| `overview(db)` | Returns event, source, session, failed-login, alert and severity counts from one read |
| `get_checkpoint(db, stream_id)`, `set_checkpoint(db, stream_id, position)` | Read a position or `None`. Save a nonnegative position for an opaque stream ID, preserving the maximum seen position |

```python
from database.db_manager import initialize_database, write_transaction
from database.repository import insert_event, set_checkpoint, update_session

path = initialize_database()
with write_transaction(path) as db:
    if event.session_id is not None:
        update_session(db, event.session_id)
    if insert_event(db, event.model_dump()):
        # Store any derived updates for this newly inserted event here.
        pass
    set_checkpoint(db, stream_id, position)
```

Here `event` is a validated, sanitized normalized model. The worker
supplies `stream_id` and `position` from its ingestion strategy. Use the
same transaction for alerts, profiles and checkpoint changes. A batch commits
on successful exit and rolls back if an exception leaves the context.
Use the event insert result to avoid applying derived updates twice.
Create a referenced session before inserting its events or alerts.

## Decisions before connecting the writer

- Agree on record identity across replay and rotation. Distinct records
  with identical text need distinct IDs. Agree on how the checkpoint
  identifies the stream generation and what a committed position means.
- Define per-event allowlists and safe diagnostics before persisting real
  records. Agree on strict type handling and how known session context
  supplies optional values.
- Review the shared model location, alert fields and evidence requirements,
  and the transaction example together. The schema checks JSON shape and
  score ranges. The worker owns event sanitization and evidence validation.

## Day 5–7 adapter review

The detection branch at `764c5d4` contains
`detection.storage.process_and_store(events, db_path)`. The adapter calls
the existing initialization, transaction, event, session and alert
functions and successfully stores normalized events and alerts.
Keep using the same SQLite schema and path. It currently processes an
explicit list of events and does not use the checkpoint functions.
Integrate generation identity, rotation and committed positions in the
worker, along with history across batches. Deduplicate before evaluating
rules and make evidence ordering deterministic before deriving IDs.
Scope risk scores and session attribution to the alert's intended
source/session or rule, with documented handling for cross-session alerts.

## Day 8–10 integration check

Remote main at `5d8d7a9` includes `9eafd19`. Its
`detection.ingest.ingest_file` reads complete JSONL records incrementally
and stores its byte checkpoint in the same transaction as events, alerts
and profiles. Use one stream ID per file generation. The checkpoint key is
the stream ID, so changing only the generation argument will not reset the
cursor. A same-size replacement tested with an unchanged stream ID
silently skipped the new file. The reader still needs rotation coordination
and a continuous entrypoint before Compose can supervise it.

The source view reads `source_profiles.activity_stats` for the persisted
score, severity, alert count and event types. Hourly counts come from
observed events. No other engine profile fields are required. Cowrie
stores logs in its named volume. An eventual worker should mount that
volume read-only and use the same `TRAPNET_DB_PATH` as Streamlit.

Repeated worker invocations on the same append-only generation preserved
event, alert and profile counts in the tested scenario. A remaining
determinism problem affects alerts with multiple matched command patterns.
The same pattern evidence produced two alert IDs over eight Python
hash seeds. Canonicalize each semantically unordered evidence list before
hashing, and add a regression test that exercises the real rule output.
