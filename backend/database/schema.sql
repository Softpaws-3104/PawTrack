-- PawTrack database schema: version 3

CREATE TABLE credentials (
    credential_id TEXT PRIMARY KEY,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),

    client_type TEXT NOT NULL
        CHECK (client_type IN ('desktop', 'extension', 'admin')),

    token_hash TEXT NOT NULL UNIQUE,

    scopes TEXT NOT NULL
        CHECK (
            json_valid(scopes)
            AND json_type(scopes) = 'array'
        ),

    created_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT,
    expires_at TEXT
);

CREATE INDEX idx_credentials_active_client
ON credentials (client_type)
WHERE revoked_at IS NULL;

CREATE TABLE schema_version (
    version INTEGER PRIMARY KEY CHECK (version > 0),
    applied_at TEXT NOT NULL
);
