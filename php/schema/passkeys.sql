CREATE TABLE IF NOT EXISTS udibo_passkey_owners (
    owner_key CHAR(64) PRIMARY KEY,
    sequence_no BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS udibo_passkeys (
    credential_key CHAR(64) PRIMARY KEY,
    owner_key CHAR(64) NOT NULL,
    sequence_no BIGINT NOT NULL,
    payload TEXT NOT NULL,
    sign_count BIGINT NOT NULL,
    backed_up INTEGER NOT NULL,
    label TEXT NOT NULL,
    last_used VARCHAR(40),
    revision BIGINT NOT NULL,
    UNIQUE (owner_key, sequence_no)
);
