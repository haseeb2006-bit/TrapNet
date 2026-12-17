# TrapNet progress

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
