CREATE TABLE IF NOT EXISTS udibo_identity_sessions (
    session_key CHAR(64) PRIMARY KEY,
    owner_key CHAR(64) NOT NULL,
    ends_ms BIGINT NOT NULL,
    revoked INTEGER NOT NULL,
    summary TEXT NOT NULL,
    UNIQUE (owner_key, session_key)
);
