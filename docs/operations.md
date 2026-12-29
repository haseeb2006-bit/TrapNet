# TrapNet deployment and operations

Run the commands from the checkout containing `compose.yaml`.

## Python and SQLite

Install 64-bit Python 3.12 for your user account from the
[Python Windows downloads](https://www.python.org/downloads/windows/).

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m database.db_manager
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check .
```

The initializer prints the database path. Its default is
`~/.trapnet/trapnet.sqlite3`. Set `$env:TRAPNET_DB_PATH` to override it for
the current PowerShell session. Store the database on a local, unsynced
filesystem with SQLite locking support. Python reads the shell environment.
Compose reads its separate `.env` file or the shell for `TRAPNET_SENSOR_ID`.

## Dashboard

From the checkout root, initialize the database and run Streamlit on
[127.0.0.1:8501](http://127.0.0.1:8501).

```powershell
.\.venv\Scripts\python.exe -m database.db_manager
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The dashboard uses read-only SQLite connections. Select **Refresh data**
to rerun its queries. The sidebar shows the latest stored event and alert
timestamps in UTC and when the view was refreshed. These timestamps are
event times; a worker heartbeat has yet to be implemented.

The Overview displays six Plotly charts and the latest ten matching alerts.
Filters for UTC dates/times, IP and session apply to both event and alert
records. Event type limits event metrics and charts. Attack category,
severity and score range limit alert metrics and charts. Distinct source
and session totals use the union of matching records. Without event- or
alert-specific filters, session-only records also contribute. Dates cover
the full selected days unless times are supplied; the upper time bound
is exclusive. Tables list the newest 100 matching records, while
aggregations include all matches.

On **Alerts**, select an alert to see its classification, rule, stored
score, reasons, techniques, supporting evidence, explicitly referenced
events and the latest 100 associated session events in chronological
order. Missing references are reported, and evidence is presented as
plain text. Structured credential keys are masked. Free-text credential
sanitization remains a detection pipeline requirement.

To preview with a separate synthetic database,
use a fresh PowerShell session and run these commands. The seeder
refuses an existing database path.

```powershell
$env:TRAPNET_DB_PATH = Join-Path $env:TEMP ("trapnet-demo-" + [guid]::NewGuid() + ".sqlite3")
$env:TRAPNET_DASHBOARD_SYNTHETIC = "1"
.\.venv\Scripts\python.exe -m data.samples.seed_dashboard $env:TRAPNET_DB_PATH
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The synthetic preview uses fixture scores. On **Alerts**, select an alert
and follow **Investigate session** or **Investigate source**. Session
search accepts an exact session ID, IP, protocol and UTC start dates.
The timeline orders events and alerts by stored time. A missing close
event or explicit closed status leaves end time and duration unknown.
Source Investigation shows observed activity and any stored detection
risk and event-type indicators.

Use **Download filtered CSV** on Events or Alerts, or the dedicated
download for a session, source or selected alert. Reports describe the
listed records and respect the page's filters and display limits. Session
activity includes up to 1,000 events and 1,000 alerts. Source lists cap
each record type at 100 while source counts cover all stored records.
Evidence reports include referenced event IDs and available event metadata.
CSV reports omit raw payloads, usernames, commands and free-text
descriptions. The exporter quotes every field and prefixes formula-like
input after checking normalized text. Native table export is disabled
so downloads use the allowlist. [OWASP CSV Injection](https://community.owasp.org/attacks/CSV_Injection)

After syncing the detection code from remote `main`, verify the
integration on a fresh SQLite database.

```powershell
$env:TRAPNET_DB_PATH = Join-Path $env:TEMP ("trapnet-ingest-" + [guid]::NewGuid() + ".sqlite3")
$env:TRAPNET_DASHBOARD_SYNTHETIC = "1"
.\.venv\Scripts\python.exe -c "from detection.ingest import ingest_file; print(ingest_file('data/samples/sample_events.jsonl', stream_id='sample-v1'))"
.\.venv\Scripts\python.exe -c "from detection.ingest import ingest_file; print(ingest_file('data/samples/sample_events.jsonl', stream_id='sample-v1'))"
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The first call stores sample events and saves a byte checkpoint. The
second reports zero new events and the same checkpoint. Both ingestion
and Streamlit read the same database path from the environment.
The ingestion function processes one pass over an append-only file.
An orchestrated volume reader and rotation handoff remain pending.

## Cowrie

On a Windows host using the WSL 2 backend, verify `wsl --version` and
`wsl --list --verbose`. If WSL is missing, use
`wsl --install -d Ubuntu` from elevated PowerShell and restart Windows.
Use `wsl --update` if the installed release is below Docker's WSL 2.1.5
minimum. Check the host against Docker Desktop's supported Windows versions
and hardware requirements. On an existing Docker VMM setup, use that backend.
Confirm that `docker version` shows a Server section and `docker info`
reports an operating system type of `linux`.
[Microsoft WSL setup](https://learn.microsoft.com/en-us/windows/wsl/install)
· [Docker Desktop Windows requirements](https://docs.docker.com/desktop/setup/install/windows-install/)

```powershell
docker compose version
docker compose config --quiet
docker compose up -d --wait
docker compose ps
```

Compose builds a local image from Cowrie 3.1.12, pinned to its Docker Hub
index digest, and copies `honeypot/cowrie.cfg` into that image. This avoids
the Windows bind mount at startup. After changing the Cowrie configuration,
run `docker compose up -d` again to rebuild and apply it. The service is
non-root, has a read-only root filesystem, drops all Linux capabilities and
has only container loopback via Docker's `none` network. The SSH listener
binds to that loopback on port 2222. Host port mappings and Telnet are
disabled. SFTP, SCP uploads, SSH forwarding and TTY capture are disabled.
Cowrie restarts unless explicitly stopped. The health check reads the
existing log file to check access without generating artificial SSH events.
Use the SSH smoke check below to verify capture and persistence.
[Cowrie release configuration](https://github.com/cowrie/cowrie/blob/v3.1.12/src/cowrie/data/etc/cowrie.cfg.dist)
· [Docker none network driver](https://docs.docker.com/engine/network/drivers/none/)

Cowrie writes JSONL at `/cowrie/cowrie-git/var/log/cowrie/cowrie.json` inside
the named `cowrie-state` volume, which also contains rotated logs and SSH
host keys. Treat logs, artifacts and Docker stdout as sensitive.
Use only dummy values for any manual login testing. Keep raw material in
the Docker volume, and share only synthetic or sanitized fixtures.
`docker compose down` retains the named volume. Keep it during restarts.
Limit access to the Docker engine and SQLite directory. Keep both local.
Streamlit opens SQLite read-only. The writer retains its existing
parameterized queries, transactions, foreign keys and WAL settings.

### Verify local capture and persistence

Run this smoke check shortly after startup, within one log rotation
interval. It opens a single connection inside the container to check for
an SSH banner, then selects the matching connection event by its client
port. It prints only the Cowrie session ID.

```powershell
$probe = @'
import socket
with socket.create_connection(("127.0.0.1", 2222), timeout=5) as connection:
    with connection.makefile("rb") as stream:
        if not stream.readline(256).startswith(b"SSH-"):
            raise SystemExit("Cowrie did not return an SSH banner")
    print(connection.getsockname()[1])
'@
$findEvent = @'
import json
import sys
from pathlib import Path
with Path("var/log/cowrie/cowrie.json").open(encoding="utf-8") as log:
    events = [json.loads(line) for line in log if line.endswith("\n")]
matches = [
    event["session"] for event in events
    if event.get("eventid") == "cowrie.session.connect"
    and event.get("src_port") == int(sys.argv[1])
    and event.get("protocol") == "ssh"
]
if not matches:
    raise SystemExit("Cowrie JSON log does not contain the probe event")
print(matches[-1])
'@
$clientPort = $probe | docker compose exec -T cowrie python3 -
if ($LASTEXITCODE -ne 0) { throw "SSH probe failed" }
$session = $findEvent | docker compose exec -T cowrie python3 - $clientPort
if ($LASTEXITCODE -ne 0) { throw "Cowrie JSON event missing" }
docker compose up -d --force-recreate cowrie
if ($LASTEXITCODE -ne 0) { throw "Cowrie recreation failed" }
$persisted = $findEvent | docker compose exec -T cowrie python3 - $clientPort
if ($LASTEXITCODE -ne 0 -or $persisted -ne $session) { throw "Cowrie log persistence failed" }
"Persisted Cowrie SSH session: $persisted"
```

### Optional live reader verification

Continue in the same PowerShell from the preceding smoke test, with
`detection/ingest.py` available. Copy only the matching benign probe
record to a temporary file. Use a new database for the check.

```powershell
$snapshot = Join-Path $env:TEMP ("trapnet-probe-" + [guid]::NewGuid() + ".jsonl")
$env:TRAPNET_DB_PATH = Join-Path $env:TEMP ("trapnet-live-" + [guid]::NewGuid() + ".sqlite3")
$selectProbe = @'
import json
import sys
from pathlib import Path
with Path("var/log/cowrie/cowrie.json").open(encoding="utf-8") as log:
    for line in log:
        if not line.endswith("\n"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("session") == sys.argv[1] and event.get("eventid") == "cowrie.session.connect":
            print(line, end="")
'@
$probeRecord = $selectProbe | docker compose exec -T cowrie python3 - $persisted
if ($LASTEXITCODE -ne 0 -or @($probeRecord).Count -ne 1) { throw "Expected one probe record" }
[IO.File]::WriteAllText($snapshot, "$probeRecord`n", [Text.UTF8Encoding]::new($false))
.\.venv\Scripts\python.exe -c "import sys; from detection.ingest import ingest_file; print(ingest_file(sys.argv[1], stream_id='local-probe-v1'))" $snapshot
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Expect one inserted event and zero alerts on the new database. The
**Security Events** view should show one loopback SSH connection.
Keep the temporary snapshot local. The [labelled demo](demo.md) exercises
detection, evidence, and source profiling separately.

## Stop, recover and troubleshoot

- Stop the dashboard with **Ctrl+C** in its terminal. Stop Cowrie with
  `docker compose stop cowrie` and resume with
  `docker compose up -d --wait`. The named volume persists. Omit volume
  deletion flags for routine shutdown.
- If the Docker client cannot open the Linux engine pipe, open Docker
  Desktop on the existing backend, wait for the engine and rerun
  `docker info --format '{{.OSType}}'`. Expect `linux`.
- If PowerShell cannot find `.venv\Scripts\python.exe`, use the folder
  that contains `compose.yaml` and `dashboard/app.py`. Recreate the
  virtual environment with Python 3.12 if the interpreter was moved.
- If SQLite is unavailable, check `TRAPNET_DB_PATH` in the PowerShell
  session that launched Streamlit and run `python -m database.db_manager`
  with the project interpreter. Use a local, writable directory for the writer.
- If port 8501 is already occupied, stop your existing Streamlit process
  or launch with `--server.port 8502` and open that loopback URL.
- If the checkpoint exceeds the log size or a file was replaced, preserve
  logs and database state and stop one-pass ingestion on that stream.
  Resume only once the file generation and checkpoint are identified.
