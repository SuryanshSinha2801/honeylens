-- HoneyLens database schema (SQLite 3). Follows SRS section 7.2.
-- Load order when ingesting: ip_enrichment -> sessions -> events / downloads.

PRAGMA foreign_keys = ON;   -- SQLite needs this on every connection

-- One row per attacker IP. Inserted as 'pending', then filled in by the APIs.
CREATE TABLE IF NOT EXISTS ip_enrichment (
    src_ip         TEXT PRIMARY KEY,
    country        TEXT,
    city           TEXT,
    lat            REAL,
    lon            REAL,
    asn            TEXT,
    isp            TEXT,
    abuse_score    INTEGER CHECK (abuse_score BETWEEN 0 AND 100),
    is_scanner     INTEGER CHECK (is_scanner IN (0, 1)),
    on_blocklist   INTEGER CHECK (on_blocklist IN (0, 1)),
    -- Not in the SRS table: AT-01 needs "enriched or marked as failed".
    geo_status     TEXT NOT NULL DEFAULT 'pending' CHECK (geo_status     IN ('pending', 'ok', 'failed')),
    abuse_status   TEXT NOT NULL DEFAULT 'pending' CHECK (abuse_status   IN ('pending', 'ok', 'failed')),
    scanner_status TEXT NOT NULL DEFAULT 'pending' CHECK (scanner_status IN ('pending', 'ok', 'failed')),
    queried_at     TEXT
);

-- One row per attacker connection. Everything below src_ip is derived from events.
CREATE TABLE IF NOT EXISTS sessions (
    session            TEXT PRIMARY KEY,
    src_ip             TEXT NOT NULL REFERENCES ip_enrichment (src_ip),
    start_ist          TEXT,
    end_ist            TEXT,
    duration_s         REAL,
    n_login_attempts   INTEGER,
    login_success      INTEGER CHECK (login_success IN (0, 1)),
    n_commands         INTEGER,
    n_unique_passwords INTEGER,
    password_entropy   REAL,
    downloaded_file    INTEGER CHECK (downloaded_file IN (0, 1)),
    client_family      TEXT,
    cluster            INTEGER,
    out_z              INTEGER CHECK (out_z   IN (0, 1)),
    out_iqr            INTEGER CHECK (out_iqr IN (0, 1)),
    out_iso            INTEGER CHECK (out_iso IN (0, 1))
);

-- One row per Cowrie log line. Columns that do not apply to an event type are NULL.
CREATE TABLE IF NOT EXISTS events (
    event_id      INTEGER PRIMARY KEY,
    session       TEXT NOT NULL REFERENCES sessions (session),
    eventid       TEXT NOT NULL,      -- event type, e.g. cowrie.login.failed
    timestamp_utc TEXT NOT NULL,
    src_ip        TEXT NOT NULL,
    src_port      INTEGER,            -- connect events
    dst_port      INTEGER,            -- connect events
    username      TEXT,               -- login events
    password      TEXT,               -- login events
    input         TEXT,               -- command events
    version       TEXT                -- client-version events
);

-- One row per file fetched in a session. Many sessions can share one sha256.
CREATE TABLE IF NOT EXISTS downloads (
    download_id INTEGER PRIMARY KEY,  -- not in the SRS, which gives this table no key
    session     TEXT NOT NULL REFERENCES sessions (session),
    sha256      TEXT NOT NULL,
    url         TEXT,
    size_bytes  INTEGER,
    entropy     REAL CHECK (entropy BETWEEN 0 AND 8)
);

-- Stops the same log line loading twice. COALESCE because SQLite treats NULLs as distinct.
CREATE UNIQUE INDEX IF NOT EXISTS ux_events_dedup ON events (
    session, timestamp_utc, eventid,
    COALESCE(username, ''), COALESCE(password, ''), COALESCE(input, ''), COALESCE(version, '')
);

CREATE INDEX IF NOT EXISTS ix_events_time      ON events (timestamp_utc);
CREATE INDEX IF NOT EXISTS ix_sessions_ip      ON sessions (src_ip);
CREATE INDEX IF NOT EXISTS ix_downloads_sess   ON downloads (session);
CREATE INDEX IF NOT EXISTS ix_downloads_sha256 ON downloads (sha256);
