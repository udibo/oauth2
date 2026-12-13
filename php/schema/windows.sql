CREATE TABLE IF NOT EXISTS udibo_windows (
    slot CHAR(65) PRIMARY KEY,
    hits BIGINT NOT NULL,
    until_ms BIGINT NOT NULL
);
