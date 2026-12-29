# Day 11–12 verification and security review

Sibi's platform work was tested on `cowrie-dashboard`. Haseeb's
`9eafd19` was verified in an archive of remote `main` at `5d8d7a9`.
The latest detection branch has no additional detection changes or evaluation
report. The engine archive and an overlay of Sibi's files were tested
separately from the working branch. Runtime tests used temporary SQLite files
and preserved the Cowrie volume.

## Verification commands

From the checkout root on Windows with Python 3.12 and Docker Desktop running:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check .
git diff --check
docker compose config --quiet
docker compose up -d --wait
docker compose ps
docker inspect trapnet-cowrie-1 --format 'health={{.State.Health.Status}} network={{.HostConfig.NetworkMode}} privileged={{.HostConfig.Privileged}} ports={{json .HostConfig.PortBindings}}'
```

Expected Docker status is `healthy`, `network=none`, `privileged=false` and
empty port bindings. The [operations guide](operations.md) contains the
controlled SSH probe, demo launch and reader restart commands. The actual
probe took place inside Cowrie's loopback namespace. Only its selected
connection record went through the one-pass reader.

| Suite | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Platform branch after fixes | 70 | 0 | 0 |
| Archived remote main | 80 | 0 | 0 |
| Archived main with current platform files overlaid | 87 | 0 | 0 |

Ruff passed on the platform branch. Both archived checks reported the same
one detection-test import-order finding. The two blocked scenarios below
are integration and evaluation dependencies, not skipped pytest cases.

## Workflow scenarios

| # | Scenario and expected result | Method and actual result | Status |
|---|---|---|---|
| 1 | A controlled local SSH connection becomes a stored event | Live banner probe, matched JSON survived Compose recreation, and archived reader stored the connection. Streamlit event count included it | Pass |
| 2 | Three same-source failures generate one AUTH-001 with matching evidence | Synthetic JSONL, two failures before restart plus one appended. One alert, score 30 / Medium, and all three records were available in the session | Pass |
| 3 | Discovery-like input produces a supported reconnaissance classification | Synthetic `uname -a` generated RECON-001, 15 / Low, consistent with observing a system-information command | Pass for fixture |
| 4 | Command patterns classify correctly without overstating the observed behavior | Synthetic `curl --version` generated CMD-001, 25 / Medium. It received T1105 despite showing only a version query. No command was run | Fail for technique accuracy |
| 5 | A benign negative fixture generates no targeted alert | Synthetic `pwd` on a separate source had no alert in the tested window | Pass |
| 6 | Stored behavior, session data and risk agree with the source page | Mixed fixture produced ACT-001 at 15 / Low. Combined database had 14 events and four alerts. Stored source risk was 85 and the dashboard displayed 85 | Pass |
| 7 | Supported reader restart or rollback preserves counters and checkpoints | Fresh reader process resumed an append and replay inserted nothing. A real SQLite trigger aborted an alert write in a temporary DB, leaving zero events and no checkpoint. Retry after removing the test trigger produced one alert | Pass for append and rollback |
| 8 | Alert evidence links to a session and source, and downloads match the chosen view | AppTest followed alert → session → source. Chrome visited five pages at 1440px with no document overflow and downloaded exactly 24 filtered demo events, excluding usernames | Pass |
| 9 | Malformed input and missing fields leave the app usable | Reader handled an invalid complete line and deferred a partial tail. Null fields and incomplete sessions were accepted. Regression test injected a legacy malformed timestamp and showed Unknown | Pass |
| 10 | Local isolation and safe display/export controls hold | Cowrie inspected healthy with no network, no ports, all Linux capabilities dropped and read-only root. Chrome smoke server listened on loopback. Tests verified escaped HTML text, command withholding, credential redaction and formula protection | Pass for tested controls |
| 11 | A replacement log generation is consumed safely | Replaced a file with same-length JSON, retained stream ID and supplied a different generation ID. Reader returned zero rows | Fail |
| 12 | A supervised service reads and rotates Cowrie logs continuously | Detection exposes a one-pass reader. No continuous rotation-aware service was available | Blocked |
| 13 | Detection metrics are reproducible from labelled data | No evaluation dataset, label manifest, scope or confusion matrix found in the reviewed branches | Blocked |

The app renders evidence and alert risk from stored results. It does not
recompute detection scores. Synthetic tests verify integration behavior
only. Precision, recall, F1 and false-positive rate remain unverified.
Haseeb should provide the evaluation unit, dataset size and label sources,
TP/FP/TN/FN counts, and per-rule metrics with zero-denominator handling.

## Prioritized findings

| Severity | Owner and component | Evidence and action |
|---|---|---|
| Critical | Haseeb · reader rotation | Same stream ID plus new generation ID and equal-length file silently skipped new data. Checkpoint identity must incorporate immutable file generation or a rotation-aware handoff. Test equal-length, shorter and longer replacements |
| High | Haseeb · alert identity | Across eight Python hash seeds, the same synthetic event with two matched command patterns generated two alert IDs. Canonicalize unordered `matched_patterns` and other set-derived evidence before hashing. Test real rule output across processes |
| High | Haseeb · worker lifecycle | `ingest_file` performs one pass. Add controlled polling or following, generation handling and a supervised entrypoint with a read-only Cowrie log mount |
| Medium | Haseeb · evidence and ATT&CK | A synthetic `curl --version` produced T1105. Require transfer evidence or label a transfer attempt with suitable telemetry. Map `uname` separately from network/configuration and process-discovery commands. Use T1110 as an interpretation of repeated failures, with confidence limited by the observations. [T1105](https://attack.mitre.org/techniques/T1105/) · [T1082](https://attack.mitre.org/techniques/T1082/) · [T1110](https://attack.mitre.org/techniques/T1110/) |
| Medium | Sibi · dashboard text | A header-style Bearer or Basic credential could leave the value visible after redaction. Mask the scheme with the credential. Fixed with regression coverage |
| Medium | Sibi · legacy timestamps | One invalid persisted timestamp could crash a rendered table or duration calculation. Parse legacy strings defensively and show Unknown when they cannot be interpreted. Fixed with AppTest coverage |
| Low | Haseeb · test lint | Ruff reported one import-order finding in `tests/detection/test_rules.py`. Organize imports on Haseeb's branch |

## Security controls and limits

- **Containment.** Cowrie can reach its own loopback listener and has no
  externally published ports or Docker socket or host directory mounts.
  A non-root account, a read-only root filesystem, dropped capabilities and
  no-new-privileges reduce what a compromised process can do.
  [Docker none network driver](https://docs.docker.com/engine/network/drivers/none/)
- **Trusted writes.** Query values are bound as SQLite parameters. The database
  uses foreign keys and uniqueness constraints. Multiple local writers
  serialized in the test, with one successful insertion for the shared event.
  Rollback preserved both the records and the reader's position together.
- **Untrusted text.** HTML fields are escaped before insertion into the
  presentation table, and commands are never evaluated. Command display
  is restricted to a short harmless allowlist. CSV selects fixed fields,
  quotes them and marks formula-like strings as text. Raw log data still
  needs restricted local storage. Free text has no universal secret detector.
  [OWASP CSV Injection](https://community.owasp.org/attacks/CSV_Injection)
- **Local data.** Git ignore rules were confirmed for secrets, raw logs,
  SQLite sidecars and generated reports. The Cowrie image is pinned by
  digest, and Python tool and app dependencies are pinned in the manifests.

## Release readiness

- [x] Platform scenarios and focused regressions passed.
- [x] Cowrie recreation, SQLite transaction recovery and supported replay passed.
- [x] Dashboard navigation, filtering and CSV browser smoke passed.
- [ ] Rotation-aware continuous ingestion and deterministic alert identity.
- [ ] Validated ATT&CK evidence and reviewed labelled evaluation results.
- [ ] Rerun the merged stack before final release work.
