CREATE TABLE IF NOT EXISTS udibo_families (
    family_key CHAR(64) PRIMARY KEY,
    blocked INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS udibo_tokens (
    access_hash CHAR(64) PRIMARY KEY,
    refresh_hash CHAR(64) UNIQUE,
    family_key CHAR(64),
    user_key CHAR(64),
    code_hash CHAR(64),
    live INTEGER NOT NULL,
    rotated_at VARCHAR(40),
    access_expires_ms BIGINT NULL,
    parent_hash CHAR(64) NULL,
    payload TEXT NOT NULL
);
CREATE INDEX udibo_by_family ON udibo_tokens(family_key);
CREATE INDEX udibo_by_user ON udibo_tokens(user_key);
CREATE INDEX udibo_by_code ON udibo_tokens(code_hash);
