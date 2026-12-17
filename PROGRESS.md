# TrapNet progress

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
- [ ] Start Cowrie and verify SSH capture and JSON log retention after
  container recreation using the [operations guide](docs/operations.md).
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
| Sibi checkout, Python 3.12.16, `python -m pytest -q` | 17 passed |
| Sibi checkout, `python -m ruff check .` and `git diff --check` | Passed |
| `python -m database.db_manager` and manual storage compatibility check | SQLite initialized. Three archived-parser events and one spec-shaped alert stored, with no foreign-key violations |
| `docker compose config --quiet` and registry manifest lookup | Passed. Pin resolves to Linux amd64 and arm64 manifests |
| `docker compose up -d` | Blocked. Docker Desktop's Linux engine pipe was unavailable. Local image presence, Cowrie startup, live capture and persistence across recreation remain unverified |

Git 2.47.1, OpenSSH, Docker CLI 29.10.1 and Compose 5.8.1 are installed.
The normal Python launcher sees 3.11.4 only. Python 3.12.16 and the pinned
test dependencies were used from a temporary isolated environment.
Windows reports WSL disabled and responds to WSL version and distro
queries with usage text. The Docker Desktop launch command was blocked
by the execution environment's policy. Follow the operations guide
on a supported host to finish runtime verification.

Both branches independently added this progress file and TrapNet
ignore rules. Preserve both contributors' notes and allow the sanitized
fixtures in both locations when reconciling those files.
