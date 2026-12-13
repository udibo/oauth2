CREATE TABLE IF NOT EXISTS udibo_codes (
    code_hash CHAR(64) PRIMARY KEY,
    payload TEXT NOT NULL
);
