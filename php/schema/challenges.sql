CREATE TABLE IF NOT EXISTS udibo_challenges (
    slot CHAR(64) PRIMARY KEY,
    payload TEXT NOT NULL,
    until_ms BIGINT NOT NULL
);
