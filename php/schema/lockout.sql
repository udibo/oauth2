CREATE TABLE IF NOT EXISTS udibo_lockouts (
    account_hash CHAR(64) PRIMARY KEY,
    failures BIGINT,
    until_ms BIGINT
);
