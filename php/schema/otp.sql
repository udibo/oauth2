CREATE TABLE IF NOT EXISTS udibo_otp_pairs (
    pair_key CHAR(64) PRIMARY KEY,
    sequence_no BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS udibo_otp (
    id_key CHAR(64) PRIMARY KEY,
    pair_key CHAR(64) NOT NULL,
    sequence_no BIGINT NOT NULL,
    issued_us BIGINT NOT NULL,
    attempts BIGINT NOT NULL,
    active INTEGER NOT NULL,
    payload TEXT NOT NULL,
    UNIQUE (pair_key, sequence_no)
);
