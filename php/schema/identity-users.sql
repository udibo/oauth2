CREATE TABLE IF NOT EXISTS udibo_identity_users (
    user_key CHAR(64) PRIMARY KEY,
    profile TEXT NOT NULL,
    native_data TEXT,
    imported TEXT,
    revision BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS udibo_identity_keys (
    lookup_key CHAR(64) PRIMARY KEY,
    user_key CHAR(64) NOT NULL
);
