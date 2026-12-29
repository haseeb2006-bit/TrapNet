# Sibi’s TrapNet interview and portfolio guide

## 30-second introduction

“I co-built TrapNet, a local SSH honeypot analysis lab. I isolated Cowrie
in Docker, kept its logs persistent, built the SQLite storage and Streamlit
SOC interface, and verified the workflow through alert evidence, session
and source investigation, and CSV export. My teammate Haseeb developed
the parsing, detections and scoring. We verified controlled live capture
and labelled fixture processing. Continuous ingestion and rotation
recovery are still release work.”

## Two-minute technical explanation

“Cowrie is an existing open-source SSH honeypot. I packaged it in a pinned
container with no host port, no network uplink, a non-root account and a
read-only root filesystem. The process writes JSON lines to a named volume.
I tested persistence by making a loopback connection, matching the exact
connection record and recreating the container.

“Haseeb's reader normalizes complete records, correlates observations,
generates alert evidence and calls the SQLite storage API. The event,
alert, profile and checkpoint writes can commit together. I designed the
schema, foreign keys, unique IDs, parameterized queries and read/write
boundary. SQLite and WAL gave us a portable local database with a
concurrent dashboard reader and serialized writers.

“I built the Streamlit and Plotly console for filtering events and alerts
and following evidence to a session or source. The UI uses read-only
queries and stored detection scores. CSV reports allowlist fields and
neutralize formula-like cells. I reproduced a bad timestamp that could
crash the UI and fixed it to display Unknown. I also fixed incomplete
redaction of header-style credentials and verified it with regression tests.

“The evidence includes a real loopback capture, staged synthetic
positive and negative events, a restart and replay check, a transactional
rollback test, and browser-verified reports. The current reader is
one-pass. We found generation and alert identity edge cases, and the
labelled detection evaluation still needs publication. I can show both
the working path and where the evidence stops.”

## Technical interview questions

| # | Question | Suggested answer |
|---|---|---|
| 1 | What problem does TrapNet solve? | It gives an analyst a way to turn local SSH observations into structured events, alerts and traceable investigations. |
| 2 | What did Cowrie supply? | The existing SSH honeypot and JSONL telemetry. TrapNet adds processing, storage and analysis. |
| 3 | What did you personally own? | Cowrie packaging and isolation, SQLite design and access, dashboard, investigations, CSV and platform validation. |
| 4 | What did Haseeb own? | Parsing, ingestion, rules, correlation, profiling, scoring, ATT&CK and detection evaluation. |
| 5 | Why Docker Compose? | It documents the reproducible Cowrie image, volume, permissions, restart policy and health check in one configuration. |
| 6 | Why pin by digest? | A digest identifies the exact upstream image content used in a build. |
| 7 | Why copy config into the image? | A tested Windows Docker VMM bind mount hung. The Dockerfile packages the same config without a runtime host bind mount. |
| 8 | How is Cowrie isolated? | It uses Docker network mode none and an internal loopback SSH listener, with no published ports. |
| 9 | What limits container permissions? | It runs non-root, drops Linux capabilities, uses no-new-privileges and a read-only root filesystem. |
| 10 | How is telemetry persisted? | Cowrie writes to a named volume that survives container replacement. |
| 11 | Why not probe SSH for health every time? | Regular SSH connections could create artificial security telemetry. The health check reads the existing log. |
| 12 | How did you prove persistence? | I matched a controlled connection by its client port and verified the same JSON record after recreation. |
| 13 | Why JSONL? | Each complete line is a record, so a reader can validate incrementally and defer a partial final line. |
| 14 | Why Python and Pydantic? | Python supports JSON processing and the local app. Pydantic validates the normalized event boundary. |
| 15 | Why SQLite? | It minimizes deployment dependencies and supports transactions, constraints and local persistence. |
| 16 | What does WAL do here? | It lets readers continue during a writer transaction, with SQLite still serializing writers. |
| 17 | What do foreign keys protect? | Events and alerts referencing a session cannot point to a missing session when enforcement is enabled. |
| 18 | How do you prevent repeated inserts? | The writer uses stable IDs and uniqueness constraints. Rule evaluation only considers newly inserted events plus context. |
| 19 | Why save the checkpoint in the transaction? | A failed write leaves the previous cursor in place, allowing safe retry. |
| 20 | How did you test rollback? | A real SQLite trigger aborted an alert write in a temporary database. Events and checkpoint were rolled back. |
| 21 | What is the remaining rotation issue? | A replacement file can inherit an old byte offset. Generation-aware checkpoint handling is required. |
| 22 | What caused alert identity drift? | Unordered matched patterns can produce a different serialized list across Python processes. |
| 23 | Why Streamlit and Plotly? | They made a local Python dashboard with interactive charts and filters practical without a separate web stack. |
| 24 | Does the UI score risk? | It displays stored alert and profile scores. The detection engine owns scoring. |
| 25 | How can an analyst verify an alert? | Inspect the linked event IDs, then follow the associated session and observed source activity. |
| 26 | Is an IP a person? | It is a network observation. NAT, VPNs and shared machines limit attribution. |
| 27 | How do you display captured commands? | Use a limited display allowlist and inert text. Omit other command text and exclude raw payloads from CSV. |
| 28 | How do you mitigate CSV formulas? | Export a fixed field set, quote cells and neutralize formula prefixes after normalization. |
| 29 | What was the timestamp regression? | Some older rows could contain malformed times. The dashboard now displays Unknown rather than throwing an error. |
| 30 | How did you test data correctness? | I compared stored counts and relations, tested concurrent writers and rollback, and checked browser downloads against filters. |
| 31 | What is the ATT&CK caveat? | A matching command is evidence of an observation, and each technique still needs justified mapping. A version query does not demonstrate a transfer. |
| 32 | Do you have detection precision and recall? | A versioned labelled evaluation is pending. Functional fixture verification cannot establish real-world effectiveness. |
| 33 | Where did AI assist? | It supported implementation, review, tests and documentation. We verified behavior with actual runs. The detection engine uses deterministic rules. |
| 34 | What would you improve first? | Safe rotation, stable alert IDs, supervised ingestion and a reviewed labelled evaluation. |

## Practice before an interview

1. Explain the [architecture](architecture.md) without slides in two minutes.
2. Run the [demo](demo.md), verify the local capture, replay the labelled
   fixture and explain the distinction between the two data sources.
3. Open AUTH-001, find its event IDs and follow the session and source.
   Download the CSV and explain why certain fields are absent.
4. Run pytest and describe how the rollback, concurrent writer and
   malformed-data cases demonstrate different failure boundaries.
5. Explain the rotation blocker and say what evidence would let you close it.

## CV

**TrapNet · Local SSH Honeypot and SOC Investigation Platform**  
Co-developed a local security lab for collecting honeypot telemetry and
investigating normalized events, alerts, sessions and observed sources.

- Packaged Cowrie in Docker with isolated networking, persisted JSONL
  logs and verified event retention after container recreation.
- Designed a SQLite repository with parameterized queries, atomic writes and
  read-only dashboard access, and built Streamlit investigation views and
  allowlisted CSV reports.
- Validated platform behavior with automated tests, a controlled live SSH
  probe, synthetic replay and a verified browser export.

## LinkedIn draft

I co-built **TrapNet**, a local cybersecurity lab for investigating
SSH honeypot activity. My work covered the Docker-isolated Cowrie
deployment, persistent logs, SQLite storage, and a Streamlit console for
alert evidence, session timelines, source activity and CSV reports.

Haseeb developed the event parser, detection rules, correlation, scoring
and source profiles. We verified a controlled live SSH capture and a
labelled fixture replay through the investigation workflow. We are
finishing continuous ingestion, rotation recovery and evaluation before
publishing the shared release.

## GitHub metadata

**Description** · Local SSH honeypot telemetry and SOC investigation with Cowrie, SQLite and Streamlit.

**Topics** · `honeypot` `cowrie` `cybersecurity` `threat-detection` `soc`
`streamlit` `sqlite` `docker-compose` `mitre-attack` `security-analytics`
