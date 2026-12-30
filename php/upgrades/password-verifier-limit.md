# Drop the password verifier concurrency argument

Remove `maxConcurrent` from `Argon2Verifier` and `ScryptVerifier`. One PHP
worker finishes each check before it starts another, so the limit was never
reached. Size the worker pool for the memory that simultaneous checks use.
