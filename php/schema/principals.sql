CREATE TABLE IF NOT EXISTS udibo_principals (
    slot CHAR(64) PRIMARY KEY,
    kind CHAR(1) NOT NULL,
    login_slot CHAR(64) UNIQUE,
    credential VARCHAR(1024),
    payload TEXT NOT NULL
);
