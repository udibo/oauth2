CREATE TABLE IF NOT EXISTS udibo_request_clients (
    owner_key CHAR(64) PRIMARY KEY,
    sequence_no BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS udibo_requests (
    owner_key CHAR(64) NOT NULL,
    slot CHAR(64) NOT NULL,
    created_ms BIGINT NOT NULL,
    sequence_no BIGINT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (owner_key, slot),
    UNIQUE (owner_key, sequence_no)
);
