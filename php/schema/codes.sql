CREATE TABLE IF NOT EXISTS udibo_codes (
    code_hash CHAR(64) PRIMARY KEY,
    expires_ms BIGINT NULL,
    payload TEXT NOT NULL
);
