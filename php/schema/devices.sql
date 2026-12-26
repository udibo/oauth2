CREATE TABLE IF NOT EXISTS udibo_devices (
    device_hash CHAR(64) PRIMARY KEY,
    user_hash CHAR(64) UNIQUE NOT NULL,
    expires_ms BIGINT NULL,
    payload TEXT NOT NULL
);
