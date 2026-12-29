# Screenshot provenance

All screenshots are from the local Streamlit application in Chrome at a
1440-pixel viewport. Each uses a separate labelled synthetic SQLite
database and documentation-range IPs.

| File | What it shows | Data source |
| --- | --- | --- |
| [overview.png](overview.png) | Event and alert totals, filters, recent alerts and activity | Dashboard seeder with 400 events and 27 pre-seeded alerts |
| [alert-investigation.png](alert-investigation.png) | AUTH-001 severity, score, rationale, ATT&CK hint and evidence | Engine-backed demo, 7 events and 2 generated alerts |
| [session-timeline.png](session-timeline.png) | Ordered observations and related alerts | Same engine-backed demo |
| [source-investigation.png](source-investigation.png) | Hourly data, related records and stored source risk | Same engine-backed demo, source score 45 |

Use [the demo](../demo.md) to reproduce the investigation data. The
screenshots show the existing app and do not represent detection
performance or real attacker activity.
