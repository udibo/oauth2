CREATE TABLE IF NOT EXISTS udibo_flow_pairs (
    pair_key CHAR(64) PRIMARY KEY,
    revision BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS udibo_flow_tokens (
    token_key CHAR(64) PRIMARY KEY,
    pair_key CHAR(64) NOT NULL,
    expires_ms BIGINT NOT NULL,
    payload TEXT NOT NULL,
    consumed_at VARCHAR(40),
    UNIQUE (pair_key, token_key)
);
