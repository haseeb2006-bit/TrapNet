# TrapNet progress

## Sibi · Day 13–14 · cowrie-dashboard

- [x] Fetched and reviewed remote main `5d8d7a9` and detection
  `9eafd19`. No newer evaluation material or detection fixes were available.
- [x] Clean Python dependency installation, Compose startup, preserved
  Cowrie signal after recreation and stop/start, and real one-pass ingestion
  through SQLite to the dashboard verified.
- [x] The labelled demo generated seven events and two alerts. Fresh
  process replay added zero. Chrome downloaded four approved evidence rows.
- [x] Prepared the README, architecture, deployment and recovery guide,
  four screenshots, demo script, portfolio guide and publication audit.
- [ ] Resolve reader rotation and supervision, multi-pattern alert IDs,
  mapping accuracy and labelled detection evaluation. Record and jointly
  approve the video and final reviewed release.

**Verdict:** Not ready for release due to specified blockers. See the
[requirements audit and final results](docs/release-readiness.md).

## Sibi · Day 11–12 · cowrie-dashboard

- [x] Audited the platform and Haseeb's latest detection commit `9eafd19`
  on remote main `5d8d7a9`. Detection rules and thresholds were left to Haseeb.
- [x] Fixed malformed legacy timestamps breaking dashboard rendering and
  header-style Bearer/Basic credentials surviving display redaction.
- [x] Tested concurrent SQLite duplicate writes, real transaction rollback
  and retry, live Cowrie persistence, cross-process append replay, all five
  dashboard pages and a Chrome CSV download with 24 matching rows.
- [x] Verified 70 platform tests, 80 archived main tests and 87 combined
  tests passed. All three suites had zero failed or skipped tests.
  Platform Ruff passed. Archived Ruff found one detection-test import issue.
- [ ] Resolve the shared rotation data-loss risk, continuous worker startup,
  multi-pattern alert-ID drift and overbroad ATT&CK mapping. Review the
  labelled evaluation once Haseeb publishes it.

The [Day 11–12 verification and security review](docs/day-11-12-verification.md)
records the live and synthetic scenarios, commands, priorities and release gate.

## Sibi · Day 8–10 · cowrie-dashboard

- [x] Reviewed Haseeb's detection commit `9eafd19`, already included in remote
  main at `5d8d7a9`. The detection code was tested in an isolated archive.
- [x] Added session and source investigation, alert navigation, chronological
  activity, stored source-risk indicators and filtered investigation CSV.
- [x] Added allowlisted exports with formula neutralization, limited captured
  command display, Cowrie restart policy and a log availability health check.
- [x] Verified live Cowrie capture through recreation and ingestion via
  Haseeb's reader into temporary SQLite. A labelled synthetic scenario
  crossed a process restart, produced one alert and source profile,
  and replayed with unchanged counts.
- [ ] Shared continuous deployment awaits a rotation-aware worker entrypoint
  and stable alert IDs for multi-pattern matches.

| Check | Observed result |
| --- | --- |
| Platform checkout | 27 tests passed and Ruff passed |
| Archived remote main | 80 tests passed. Ruff reported one import-order issue in `tests/detection/test_rules.py` |
| Cowrie | Healthy after Compose recreation. Controlled SSH event persisted. Network mode none, no published ports, no privilege escalation, runtime data in volumes |
| Combined workflow | Four events and one alert in temporary SQLite. One live SSH connection and three synthetic failures across two ingestion processes. Valid foreign keys, stored source score 30, alert → session → source navigation passed |
| Report smoke check | Streamlit ran on loopback. Chrome downloaded exactly the 24 events matching a demo IP, with no usernames in the report |
| Rotation and alert ID probes | Same-size log replacement with unchanged stream ID was skipped. The same multi-pattern evidence produced two IDs across eight hash seeds |

The previous one-batch auth rule failure, event replay duplicates, and
combined risk assignment are addressed in the supported tests by persisted
correlation, deduplication before detection and per-detection scoring.
Continuous reading of the Cowrie volume and recovery after rotation still
need joint work. A project virtual environment backed by user-local
Python 3.12.16 was repaired after the previous temporary Python runtime
stopped launching.

## Sibi · Day 5–7 · cowrie-dashboard

- [x] Reviewed remote main at `26befc2` and the detection branch at `764c5d4`.
- [x] Added Plotly event and login trends, top source IPs, categories,
  severity and risk distributions, recent alerts and full-data aggregates.
- [x] Added UTC date/time, IP, session, event type, category, severity and
  score filters. Dashboard reads one SQLite snapshot per refresh.
- [x] Added alert drill-down with stored classification, score, evidence,
  exact event references, missing-reference status and session activity.
- [x] Reran live Cowrie capture, persistence and isolation checks.
- [x] Verified actual detection-adapter outputs in SQLite and the dashboard.
- [ ] Automatic ingestion, atomic checkpoints and cross-batch/restart
  detection correctness remain blocked on detection branch changes.

### Verification (2026-12-18)

| Check | Actual result |
| --- | --- |
| Sibi checkout baseline, pytest / Ruff | 23 passed / passed |
| Sibi Day 5–7, pytest / Ruff | 24 passed / passed |
| Isolated detection branch archive, pytest / Ruff | 71 passed / failed with two import-order findings in detection tests |
| Cowrie / Docker VMM | Started existing service, verified SSH capture and persistence after recreation. Network `none`, no published ports |
| Live batch path | One controlled SSH connection normalized with Haseeb's parser, stored through his batch adapter, shown in Streamlit AppTest |
| Synthetic positive / negative | Three failed logins in one batch produced one AUTH-001 Medium alert scored 30 with three event IDs. Two failures produced no alert. Both scenarios used temporary SQLite databases |
| Dashboard | AppTest displayed live and synthetic events, generated alert and its exact evidence links. Loopback server HTTP health and root checks passed |
| Replay | Exact event batch replay inserted zero events and alerts. SQLite foreign-key check passed |

### Detection review

Parser fixes cover position-based IDs, allowlisted fields, strict types
and safe error messages. The initial rules and risk bands work with
schema v1, and the adapter calls Sibi's connection and write API.
No separately validated shared alert model or continuous worker exists.
Main contains the parser fixes; rules, scoring and storage commits are
on the detection branch.

**Blockers verified with isolated probes**

- The third failed login in a separate batch did not trigger AUTH-001.
  The adapter has no persisted correlation window or checkpoint writes.
- Three copies of the same normalized event triggered AUTH-001.
  Detection runs before event deduplication.
- Two unrelated sources' detections both received the combined score of
  40. Per-alert scoring and source/session attribution need coordination.
- An identical multi-pattern command produced two distinct alert IDs
  across eight Python hash seeds because unordered pattern matches enter
  the evidence used to derive the ID.

Additional review concerns include session end times being updated for
every event, a source profile writer that is not called, stream and
generation identifiers with ambiguous delimiter-based composition, and
free-text commands that may contain credentials. Rule classification and
ATT&CK technique choices need additional test coverage and review.

The live probe and labelled scenarios used explicit batch calls, not
an automated worker. The shared week-one MVP remains incomplete until
the blockers are resolved and tested together. Sibi's independent
dashboard work is complete. The local Python 3.12 environment and
required Plotly dependency are installed in the ignored `.venv`.

## Sibi · Day 3–4 · cowrie-dashboard

- [x] Added reusable SQLite event and alert writes, session and source
  profile updates, filtered queries, overview counts and an atomic
  write transaction with checkpoint access. Existing schema v1 is compatible.
- [x] Added the loopback-only, read-only Streamlit dashboard with an
  overview, security events, alerts, filters, refresh and status indicators.
- [x] Verified dashboard rendering with three events from Haseeb's parser
  and a separately labelled synthetic alert scored 75 / High.
- [x] Reran the documented Cowrie SSH smoke check. The test event remained
  in the named volume after container recreation. Docker confirmed no
  published ports and networking set to `none`.
- [ ] Review the storage contract with Haseeb and connect his ingestion
  worker when it is available. Automatic capture-to-dashboard ingestion
  and live detection alerts are pending.

| Day 3–4 verification | Result |
| --- | --- |
| Sibi checkout, Python 3.12.16, `python -m pytest -q` | 23 passed |
| Detection branch archive at `7142abf`, `python -m pytest -q` | 22 passed |
| `python -m ruff check .` | Passed on both checkouts |
| Streamlit 1.68.0 | AppTest rendered the stored parser events and synthetic alert. An actual server returned successful loopback health and root HTTP responses |
| Cowrie 3.1.12 | Live SSH, JSON capture and persistence across recreation passed |

GitHub and the local `origin/detection-engine` both reported `7142abf`.
That commit provides the normalized event model, parser and fixture
replay. No alert model, rules or ingestion writer were available on the
branch. The alert write API follows the specification's proposed mapping.
The writers require sanitized input. The outstanding parser and contract
review items below still apply to production ingestion.

## Sibi · Day 1–2 · cowrie-dashboard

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
