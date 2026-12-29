# Day 13–14 release readiness

**Verdict · Not ready for release due to specified blockers.**
Sibi's platform and preparation are complete. The project definition of
done still requires a reviewed integrated release, supervised ingestion
with safe rotation, stable alert identity, accurate mapping, labelled
evaluation and a joint demonstration review.

## Requirements audit

| Priority | Specification area | Status | Evidence or remaining dependency |
| --- | --- | --- | --- |
| P0 | Cowrie and Compose | Complete | Pinned image built on Windows Docker VMM, service became healthy, no published ports |
| P0 | Persistent security logging | Complete | Controlled SSH connection captured and retained after recreation |
| P0 | Automated ingestion | Blocked | Explicit one-pass reader works. No supervised continuous reader or rotation-safe volume handoff |
| P0 | Normalization | Complete | Real SSH connection and synthetic JSONL parsed and stored |
| P0 | Classification, alert evidence and risk bands | Partial | Confirmed rule, evidence IDs and expected severity in fixture. Broad command-pattern rule can overstate behavior |
| P0 | SQLite and shared data access | Complete | Schema, read-only dashboard, filters, uniqueness, transactions, rollback and concurrent writes verified |
| P0 | Idempotency and recovery | Partial | Append-only resume and repeat of the same file passed. Same-size replacement can skip records and unordered evidence can alter alert IDs |
| P0 | SOC dashboard and visualizations | Complete | Overview, alerts, filters, charts, freshness indicators and Chrome checks |
| P0 | Alert and session investigation | Complete | Evidence links, timestamps, timelines, missing metadata and related alerts verified |
| P0 | Reproducible local setup | Partial | Clean Python environment, Cowrie and Streamlit ran. Compose does not yet supervise the reader |
| P0 | End-to-end demo | Partial | Controlled live record and labelled synthetic detection pipeline verified through the dashboard. Integrated unattended rotation remains blocked |
| P1 | Behavior, source profiling and correlation | Partial | Stored counts, aggregate source risk and cross-batch correlation verified. Independent behavior validation and longitudinal evaluation pending |
| P1 | MITRE ATT&CK and explanations | Partial | Engine evidence and rationale render. T1105 on a version query still lacks observable transfer evidence |
| P1 | Source investigation and CSV | Complete | Chrome verified navigation, evidence download and stored source risk. Report tests cover credentials and formula-like values |
| P1 | Infrastructure hardening and recovery tests | Complete for local scope | Non-root, dropped capabilities, no privilege escalation, read-only root, loopback UI, append replay and transaction rollback verified |
| P1 | Automated tests | Partial | Platform and archived detection suites pass. One archived Ruff finding and targeted correctness failures remain |
| P1 | Detection performance evaluation | Blocked | Latest detection branch has no versioned labels, confusion matrix or evaluation report. Precision, recall, F1 and false-positive rate remain unverified |
| P1 | Technical docs, diagrams and screenshots | Complete | README, deployment, data contract, architecture, provenance and demo script |
| P1 | Video and joint release review | Pending | Sibi records manually. Both contributors review the final integrated revision and agree to publication |
| P1 | Telnet | Deferred | Disabled. SSH is the verified capture channel |
| P2 | ML, extra rule categories and advanced reporting | Deferred | Optional work after the mandatory release checks |

## Final verification

| Check | Result |
| --- | --- |
| Clean temporary Python 3.12 environment installed from manifests | 70 passed, 0 failed, 0 skipped. Ruff passed |
| Isolated archive of remote main `5d8d7a9` containing Haseeb's `9eafd19` | 80 passed, 0 failed, 0 skipped. Ruff flagged one import-order issue in `tests/detection/test_rules.py` |
| Remote main with current platform files overlaid in a temporary directory | 87 passed, 0 failed, 0 skipped. The same detection-test Ruff finding remained |
| Docker VMM and live loopback SSH | Compose validated; Cowrie ran isolated; selected connection record survived recreation and stop/start and was stored once by the reader |
| Live event and labelled fixture in temporary SQLite | Streamlit displayed eight events. The two alerts came from synthetic input. Foreign keys passed and the live source's event was available for export |
| Labelled demo and fresh-process replay | 7 events and 2 alerts. AUTH-001 was Medium / 30. RECON-001 was Low / 15. Benign source generated no alert. Source risk was 45 and replay added zero |
| Browser and CSV | Four screenshots captured. The AUTH evidence export returned the selected alert and three referenced event rows without usernames |
| Blocked checks | Unattended rotation and recovery, and detection performance metrics |

Test commands are in [operations](operations.md); fixture and replay
commands are in [the demo](demo.md). The prior [security report](day-11-12-verification.md)
documents independent rollback and cross-process checks. Fixture scores
verify expected behavior and do not establish effectiveness in the wild.

## Open issues for Haseeb

1. **Critical · rotation data-loss risk.** Ingest a complete line, replace
   the file with a different same-size complete record, then reuse the
   stream ID with a new generation ID. The replacement is skipped.
   Identify and checkpoint generations separately and test equal, shorter
   and longer replacements.
2. **High · alert ID drift.** Run the same synthetic multi-pattern command
   event through fresh Python processes with different hash seeds. Eight
   seeds produced two IDs. Canonicalize unordered evidence before hashing.
3. **High · continuous service.** The reader is a function for one pass.
   Supply a supervised rotation-aware entrypoint reading the volume
   read-only, with a shared SQLite path and documented recovery behavior.
4. **Medium · ATT&CK and evaluation.** A synthetic version query mapped to
   T1105 without evidence of transfer. Tighten the rule or its mapping.
   Publish versioned labels, evaluation unit and sample size,
   TP/FP/TN/FN, metric formulas and zero-denominator handling.
5. **Low · Ruff.** Organize the imports in the detection rule tests.

No subsequent detection/evaluation commits were available after fetching
both remote branches. The existing detection code is already in remote
main. [Day 11–12 review](day-11-12-verification.md)

## Publication review

Scanned the 109 distinct blobs reachable from local branches and fetched
remote refs at the review snapshot. No matching private-key markers,
recognized token formats, SQLite magic bytes, machine-specific home paths
or non-documentation IPv4 values in structured event IP fields were found.
The credential-setting hit was a dummy input in
`tests/detection/test_parser.py`. Tracked and historical path inspection
found no raw log captures, runtime SQLite databases, virtual environments
or downloaded suspicious files. Review scope excludes unreceived branches,
unreachable objects and secrets that evade the tested patterns. The current
documentation and screenshots are based on approved synthetic fixtures.

Runtime exclusions cover the intended raw-data and reports directories,
SQLite sidecars, .env secrets and .venv. Keep raw logs, database files and
unreviewed recordings outside Git. If either contributor finds a historical
credential, rotate it and agree on history remediation before publication.
Dependency and font acknowledgements are in the [README](../README.md).

## Required actions and manual release

1. No new software or local configuration is required on the verified
   machine. Cowrie can be checked with `docker compose ps` and started
   with `docker compose up -d --wait`; expect healthy status and no
   published ports. For a fresh setup follow [operations](operations.md).
2. Existing screenshots are ready for review. Manually record the
   four-minute walkthrough in [demo.md](demo.md). Rehearse alert evidence,
   session/source navigation and the CSV download. Save the video locally.
3. In GitHub Desktop, confirm `cowrie-dashboard`, review the changes,
   create your commit and push when ready. Fetch Haseeb's fixes when
   available. The joint PR review and merge into main remain manual.
4. On the merged revision, rerun the platform and detection suites,
   including rotation, restart, replay, evidence accuracy and the
   evaluation. Both contributors should review the screenshots, video,
   sources, Git history and license notices on the exact revision.
5. After approval, open GitHub **Releases → Draft a new release**. Choose
   `v0.1.0` targeting the verified main revision, describe what was tested,
   and link the reviewed demo. Keep the repository private until both
   contributors approve visibility. Publish only after the joint review.
   [GitHub releases](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)

**Suggested commit** · `Document TrapNet deployment, verification and portfolio demo`  
**Suggested PR** · `Day 13–14 | TrapNet deployment and release readiness`  
**Candidate tag after sign-off** · `v0.1.0`
