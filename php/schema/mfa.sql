CREATE TABLE IF NOT EXISTS udibo_mfa (
    user_key CHAR(64) PRIMARY KEY,
    payload TEXT NOT NULL
);
