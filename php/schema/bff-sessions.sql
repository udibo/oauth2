CREATE TABLE IF NOT EXISTS udibo_bff_sessions (
    slot CHAR(64) PRIMARY KEY,
    binding CHAR(64) NOT NULL,
    subject_key CHAR(64),
    sid_key CHAR(64),
    refresh_key CHAR(64),
    created_ms BIGINT NOT NULL,
    lease_id CHAR(64),
    lease_until BIGINT,
    payload TEXT NOT NULL
);
