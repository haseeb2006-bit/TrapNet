
# TrapNet — Project Progress

## Haseeb — Detection Engine

### Day 1–2 — Parser and Replay Foundation

- [x] Created the detection package structure.
- [x] Created the shared `NormalizedEvent` data model.
- [x] Implemented the Cowrie JSONL parser and event normalisation.
- [x] Added UTC timestamp and source IP validation.
- [x] Added credential sanitisation and event-specific allowlists.
- [x] Added handling for malformed, invalid, blank, and incomplete JSON records.
- [x] Created synthetic Cowrie JSONL test data.
- [x] Implemented the replay runner and duplicate event detection.
- [x] Fixed event ID collisions.
- [x] Added strict validation for optional fields and non-finite numbers.
- [x] Added parser and replay tests.

### Day 3–4 — Detection and Storage

- [x] Implemented authentication failure detection.
- [x] Implemented reconnaissance detection.
- [x] Implemented suspicious command detection.
- [x] Implemented repeated activity detection.
- [x] Added configurable detection thresholds and time windows.
- [x] Implemented explainable risk scoring from 0–100.
- [x] Added severity classification: Low, Medium, High and Critical.
- [x] Added initial MITRE ATT&CK technique mapping.
- [x] Created the detection engine to connect rules and scoring.
- [x] Integrated normalized events with Sibi's SQLite database functions.
- [x] Implemented alert generation and SQLite persistence.
- [x] Added stable alert IDs and duplicate prevention during replay.
- [x] Added detection engine, rules and storage tests.

### Verification

- Pytest: 70 passed, 1 skipped, 0 failed.
- Synthetic fixture: 6 valid events parsed.
- Detection test: reconnaissance rule successfully triggered.
- SQLite integration: 6 events and 1 alert inserted.
- Replay test: second run inserted 0 duplicate events and 0 duplicate alerts.
- Docker CLI test remains skipped because Docker CLI is unavailable in the current test environment.

### Remaining Work

- [ ] Finalise and formally agree on the shared event/database contract with Sibi.
- [ ] Connect persistent Cowrie log ingestion to the detection engine.
- [ ] Implement persistent source IP profiling and cross-batch correlation.
- [ ] Review and refine MITRE ATT&CK mappings.
- [ ] Connect generated detection alerts to Sibi's dashboard.
- [ ] Test detection using live Cowrie activity.
- [ ] Complete end-to-end integration and documentation.

## Sibi — Day 1–2 — Cowrie and Database Foundation

- [x] Verified the active branch and reviewed the specification and Git history.
- [x] Validated the Compose configuration with Cowrie 3.1.12.
- [x] Initialized SQLite schema v1 and verified constraints, indexes and persistence.
- [x] Replayed sanitized sample events through Haseeb's parser and stored them in a temporary database.
- [x] Verified startup using the repository's Compose configuration.
- [x] Verified a live SSH banner, JSON event capture and retention after container recreation.
- [x] Normalized live connection events and verified records in SQLite.
- [ ] Agree with Haseeb on the storage contract before connecting persistent ingestion.

---

## Sibi — Day 3–4 — Database and Dashboard Foundation

- [x] Added reusable SQLite event and alert write functions.
- [x] Added session and source profile updates.
- [x] Added filtered queries, overview counts and atomic write transactions with checkpoint access.
- [x] Added a loopback-only, read-only Streamlit dashboard.
- [x] Added overview, security events, alerts, filters, refresh and status indicators.
- [x] Verified dashboard rendering with parser events and a synthetic alert.
- [x] Reran the Cowrie SSH smoke test.
- [x] Verified event persistence after container recreation.
- [ ] Review and agree on the storage contract with Haseeb.
- [ ] Connect the ingestion worker when available.
- [ ] Complete automatic capture-to-dashboard ingestion and live detection alerts.

### Day 3–4 Verification

- Sibi checkout: 23 tests passed.
- Detection branch archive at commit `7142abf`: 22 tests passed at the time of review.
- Ruff: Passed on both checkouts.
- Streamlit dashboard rendering and HTTP health checks: Passed.
- Cowrie SSH, JSON capture and persistence checks: Passed.
- Docker networking isolation and container configuration: Verified.

### Additional Infrastructure Verification

- Cowrie 3.1.12 pinned by digest.
- SQLite schema v1 constraints, indexes and persistence verified.
- Docker networking set to `none`, with no published ports.
- Container configured with a read-only root filesystem and persistent named volume.
- Live Cowrie events successfully parsed and stored in SQLite.
- Dashboard successfully rendered stored events and a synthetic alert.

---

## Shared Integration Work

- [ ] Finalise the normalized event and database storage contract.
- [ ] Connect Cowrie log ingestion to the detection parser.
- [ ] Store normalized events in SQLite.
- [ ] Connect detection alerts to the dashboard.
- [ ] Run end-to-end tests using live Cowrie activity.
- [ ] Complete documentation, screenshots and demonstration.
