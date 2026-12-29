# Four-minute TrapNet demonstration

The recorded walkthrough is manual. The fixture, expected results and
navigation below are reproducible. Capture the screens yourself and add
your own narration. The repository screenshots can serve as backup visuals.

## Prepare the demo

Run from the checkout root after setup in the [operations guide](operations.md).
Use a checkout containing both `dashboard/app.py` and `detection/ingest.py`
for engine-backed steps. The platform branch can independently launch the
synthetic dashboard preview from the README.

```powershell
docker compose up -d --wait
docker compose ps
$env:TRAPNET_DB_PATH = Join-Path $env:TEMP ("trapnet-video-" + [guid]::NewGuid() + ".sqlite3")
$env:TRAPNET_DASHBOARD_SYNTHETIC = "1"
.\.venv\Scripts\python.exe -c "from detection.ingest import ingest_file; print(ingest_file('data/samples/final_demo.jsonl', stream_id='final-demo-v1'))"
.\.venv\Scripts\python.exe -c "from detection.ingest import ingest_file; print(ingest_file('data/samples/final_demo.jsonl', stream_id='final-demo-v1'))"
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Expected first result is **7 events and 2 alerts**, followed by **0 new
events and alerts** with the same checkpoint. The fixture labels are
repeated authentication failures on `192.0.2.10` (AUTH-001, 30 / Medium),
system discovery on the same source (RECON-001, 15 / Low), and one benign
command event on `192.0.2.20` with no alert. The primary source's stored
aggregate score is 45. Fixture command strings are data. The live probe
separately opens an SSH connection and reads its banner inside Cowrie.
Use the documented [SSH probe](operations.md#verify-local-capture-and-persistence)
to show the matched event and volume persistence.

## Recording run of show

| Time | Show and do | Narration and expected outcome |
| --- | --- | --- |
| 0:00–0:25 | Open the labelled Overview at `http://127.0.0.1:8501` | “TrapNet helps an analyst turn SSH honeypot observations into evidence they can investigate.” The fixture screen has seven events and two alerts |
| 0:25–0:50 | Open the [architecture diagram](architecture.md) | “Cowrie collects. The detection reader normalizes and scores. SQLite stores. Streamlit reads and presents.” Point out the explicit snapshot handoff and one-pass reader |
| 0:50–1:20 | Show `docker compose ps`, then the documented banner probe output in a separate PowerShell window | “Cowrie is healthy with no published ports. This local probe generates a connection event that survives recreation.” Show only the matched session status |
| 1:20–1:50 | Show both labelled fixture ingest results, then select **Security Events** | “The fixture generated seven normalized events. A fresh process replay added zero. The live probe and the fixture are separate validation inputs” |
| 1:50–2:25 | Select **Alerts**, open **Repeated authentication failures**, scroll to evidence | “The rule reached three failures. This alert is Medium with a score of 30. Its evidence links to the underlying events.” Show the listed event IDs and the score rationale |
| 2:25–2:55 | Click **Investigate session**, then **Investigate source** | “The session orders stored activity over time. The source page combines observed counts with the engine's stored score of 45. IPs are network indicators.” |
| 2:55–3:15 | Click **Download source CSV** or return to the alert and download its evidence | “The export selects approved columns and omits passwords, commands and raw payloads.” Show the downloaded report headers or preview the fixture CSV |
| 3:15–3:40 | Show the [release audit](release-readiness.md) and tests | “We verified local isolation, rollback, append-only replay and investigation. Rotation, continuous unattended ingestion and measured detection performance are still being finalized” |
| 3:40–4:00 | Return to the overview and name both contributors | “I handled Cowrie isolation, data persistence, the analyst interface and platform validation. Haseeb built the parser, rule engine and profiling. We shared integration and testing.” |

## Record manually

1. Start the prepared local dashboard and the isolated Cowrie service.
   Keep the demo label visible and close tabs with account or local runtime data.
2. In the browser window, try **Win+Alt+R** to start and stop a test
   recording with Xbox Game Bar. Use **Win+Alt+M** to toggle the microphone
   if needed. Play back the MP4 from **Videos → Captures** to confirm
   readable text and audible narration. If the terminal cannot be captured,
   show the documented probe result as a separate clip or a redacted still.
   [Microsoft recording instructions](https://support.microsoft.com/en-gb/accessibility/windows/use-a-screen-reader-to-record-your-screen-with-xbox-game-bar)
3. Follow the table above and narrate the live versus synthetic distinction.
   Record the terminal probe and the dashboard as separate clips if clearer.
4. Review the full recording for private paths, credentials, raw logs and
   unreadable text. Stop Streamlit with **Ctrl+C** and use
   `docker compose stop cowrie` if you want to stop Cowrie and retain its volume.
5. Save the clip locally. Upload or attach it only after contributor approval.
