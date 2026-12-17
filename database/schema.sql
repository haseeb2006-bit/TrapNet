CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    sensor_id TEXT,
    source_ip TEXT,
    protocol TEXT,
    start_time TEXT,
    end_time TEXT,
    status TEXT
) STRICT;

CREATE TABLE events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    session_id TEXT REFERENCES sessions(session_id),
    source_ip TEXT,
    protocol TEXT,
    event_type TEXT NOT NULL,
    sensor_id TEXT,
    event_data TEXT NOT NULL CHECK (json_valid(event_data) AND json_type(event_data) = 'object')
) STRICT;

CREATE TABLE alerts (
    alert_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    session_id TEXT REFERENCES sessions(session_id),
    source_ip TEXT,
    rule_id TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    severity TEXT NOT NULL CHECK (
        severity = CASE
            WHEN risk_score < 25 THEN 'Low'
            WHEN risk_score < 50 THEN 'Medium'
            WHEN risk_score < 80 THEN 'High'
            ELSE 'Critical'
        END
    ),
    description TEXT NOT NULL,
    evidence TEXT NOT NULL CHECK (json_valid(evidence) AND json_type(evidence) = 'object'),
    mitre_techniques TEXT NOT NULL CHECK (
        json_valid(mitre_techniques) AND json_type(mitre_techniques) = 'array'
    ),
    score_reasons TEXT NOT NULL CHECK (
        json_valid(score_reasons) AND json_type(score_reasons) = 'array'
    )
) STRICT;

CREATE TABLE source_profiles (
    source_ip TEXT PRIMARY KEY,
    first_seen TEXT,
    last_seen TEXT,
    event_count INTEGER NOT NULL DEFAULT 0 CHECK (event_count >= 0),
    session_count INTEGER NOT NULL DEFAULT 0 CHECK (session_count >= 0),
    activity_stats TEXT NOT NULL DEFAULT '{}' CHECK (
        json_valid(activity_stats) AND json_type(activity_stats) = 'object'
    )
) STRICT;

CREATE TABLE ingestion_state (
    stream_id TEXT PRIMARY KEY,
    last_committed_position INTEGER NOT NULL CHECK (last_committed_position >= 0)
) STRICT;

CREATE INDEX sessions_source_time ON sessions (source_ip, start_time);
CREATE INDEX sessions_time ON sessions (start_time);
CREATE INDEX events_time ON events (timestamp);
CREATE INDEX events_type_time ON events (event_type, timestamp);
CREATE INDEX events_source_time ON events (source_ip, timestamp);
CREATE INDEX events_session_time ON events (session_id, timestamp);
CREATE INDEX alerts_time ON alerts (timestamp);
CREATE INDEX alerts_source_time ON alerts (source_ip, timestamp);
CREATE INDEX alerts_session_time ON alerts (session_id, timestamp);
CREATE INDEX alerts_severity_time ON alerts (severity, timestamp);
