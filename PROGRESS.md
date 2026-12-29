# TrapNet progress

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

- [x] Verified the active branch and reviewed the specification and Git history.
- [x] Reviewed `origin/detection-engine` at `7142abf`. A read-only remote
  check confirmed GitHub had the same head at review time.
- [x] Validated the rendered Compose configuration with Cowrie 3.1.12 pinned
  by digest, container-only loopback SSH, persistent state and disabled Telnet.
- [x] Initialized SQLite schema v1 and verified its constraints, indexes,
  connection settings, concurrent visibility and persistence after reopening.
- [x] Replayed the sanitized sample through Haseeb's parser and stored the
  resulting events and a synthetic spec-shaped alert in a temporary database.
- [x] Verified startup on Docker VMM using the repository's Compose
  configuration. The image packages `honeypot/cowrie.cfg` at build time,
  avoiding the Windows runtime bind mount.
- [x] Verified a live SSH banner, JSON event capture, and retention after
  container recreation using the [operations guide](docs/operations.md)
  smoke check with the repository's Compose configuration.
- [x] Normalized two live connection events with Haseeb's parser and verified
  both records in a reopened SQLite database.
- [ ] Agree with Haseeb on the [storage contract](docs/data-contract.md)
  before wiring the parser to persistent storage.

## Parser review

The Day 1–2 parser and basic replay are implemented. The parser produces UTC
timestamps, preserves missing optional values, validates source IPs and
omits a top-level `password`. Replay can process valid fixture records
after malformed lines and skip events tracked by its in-memory set. The
fixture uses a documentation-range IP and dummy values. The event shape
fits the SQLite columns, including nullable protocol and sensor.

**Verdict. Hold the merge pending parser fixes and contract review.**
Identical records collapse under content-only event IDs. Arbitrary and
nested values survive normalization, invalid IP values appear in the
diagnostic, and non-finite numbers can enter event data. An extreme
offset timestamp can also raise an uncaught `OverflowError`. The parser
coerces malformed optional values to strings, and explicit tests for
these cases are missing. There is no alert model or agreed shared model
location yet. Durable checkpointing and rule/detection work are scheduled
separately.

## Verification

| Check | Observed result |
| --- | --- |
| Archived detection branch, Python 3.12.16, `python -m pytest -q` | 22 passed |
| Archived detection branch, `python -m ruff check .` | Passed |
| Archived detection replay CLI on Haseeb's fixture | 6 valid records, 1 malformed, 1 incomplete |
| Sibi checkout, Python 3.12.16, `python -m pytest -q` | 18 passed |
| Sibi checkout, `python -m ruff check .` and `git diff --check` | Passed |
| `python -m database.db_manager` and manual storage compatibility check | SQLite initialized. Three archived-parser events and one spec-shaped alert stored, with no foreign-key violations |
| `docker compose config --quiet` and `docker compose up -d` | Passed on `desktop-linux` using the repository configuration. The local build used the pinned Cowrie 3.1.12 base |
| Documented SSH smoke check | Passed on the `trapnet` Compose project. Cowrie returned an SSH banner and wrote a connection event. The same event was readable after recreation under a different container ID, and a second SSH probe generated a new event |
| Inspection of the recreated container | Running with networking set to `none`, a read-only root filesystem, no published ports, and a named volume for state |
| Live parser and SQLite compatibility check | Haseeb's parser at `7142abf` accepted both connection events from the repository Compose deployment. The earlier override run also verified that its two live records survived reopening SQLite with no foreign-key violations |

Git 2.47.1, OpenSSH, Docker CLI 29.10.1 and Compose 5.8.1 are installed.
Docker Desktop is now operational on the Docker VMM backend with the
`desktop-linux` context and a Linux server. Both test suites and Ruff were
run with Python 3.12.16 and the pinned dependencies in the isolated test
environment. The original Windows bind mount hung during container
creation, and a bind mount outside OneDrive reproduced the hang. The
repository Dockerfile now copies in the existing Cowrie configuration at
build time. The main `trapnet` project is running on the existing Docker
VMM backend with the verified JSON log in its named volume.

Both branches independently added this progress file and TrapNet
ignore rules. Preserve both contributors' notes and allow the sanitized
fixtures in both locations when reconciling those files.
