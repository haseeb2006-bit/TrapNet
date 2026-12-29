# TrapNet architecture

## Local deployment and the verified processing path

```mermaid
flowchart LR
    subgraph vm["Docker Desktop Linux engine"]
        subgraph isolated["Cowrie · network mode none"]
            Probe["Benign SSH banner probe"] --> SSH["Cowrie SSH · container loopback"]
        end
        SSH --> Volume[("cowrie-state named volume\ncowrie.json and rotated logs")]
    end
    subgraph host["Windows local workspace"]
        Selected["Selected controlled log snapshot"]
        Fixture["Labelled JSONL fixture"]
        Ingest["Explicit ingest_file call"]
        Parse["Normalize and sanitize"]
        Detect["Rules, correlation and scoring"]
        Write["SQLite transaction"]
        DB[("SQLite + WAL")]
        Dashboard["Streamlit · host loopback only"]
        Selected --> Ingest
        Fixture --> Ingest
        Ingest --> Parse --> Detect --> Write --> DB
        DB -->|read only| Dashboard
    end
    Volume -. "Explicit verified handoff" .-> Selected
```

Compose starts Cowrie. The host starts Streamlit and invokes the one-pass
reader when the detection code is present. Cowrie has no published host
ports, network uplink or Docker socket mount. Its health check reads the log
file without creating a new observation. Automatic volume following
and rotation-safe handoff are open integration work.

## Stored relationships

```mermaid
erDiagram
    SESSIONS o|--o{ EVENTS : "optional session_id FK"
    SESSIONS o|--o{ ALERTS : "optional session_id FK"
    EVENTS }o..o{ ALERTS : "evidence event IDs in JSON"
    SOURCE_PROFILES o|..o{ EVENTS : "source IP lookup"
    SOURCE_PROFILES o|..o{ ALERTS : "source IP lookup"
    INGESTION_STATE {
        string stream_id PK
        integer last_committed_position
    }
```

Solid lines represent enforced foreign keys. Source lookup and evidence
references are application-level associations. The checkpoint has its own
key and shares a transaction with event, alert and profile writes.
[Storage API and compatibility](data-contract.md)

## Analyst workflow

```mermaid
flowchart LR
    Overview --> Alerts["Filter alerts"]
    Alerts --> Evidence["Read stored evidence, score and technique"]
    Evidence --> Session["Chronological session timeline"]
    Evidence --> Source["Observed source activity and stored risk"]
    Session --> Source
    Source --> Alerts
    Evidence --> Report["Download allowlisted CSV"]
    Session --> Report
    Source --> Report
```

The dashboard reads stored scores. Evidence remains inert text and reports
omit raw commands and credentials. Missing event references and unknown
session end times are shown explicitly.
