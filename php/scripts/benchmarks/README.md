# Manual PHP measurements

From php/ after installing Composer development dependencies, run

```sh
php scripts/benchmarks/oauth.php
php scripts/benchmarks/oauth.php bearer dpop
OAUTH_PROFILE=1 php -d xdebug.mode=profile -d xdebug.start_with_request=yes scripts/benchmarks/oauth.php refresh
```

The last command assumes Xdebug is already available. Inspect its cachegrind
output separately. The profile includes seeding and one batch of up to 100
requests. Keep Xdebug off for timing. Record PHP, OpenSSL, CPU and OS.

Optional case names are bearer, signature, dpop, code, refresh, credentials,
cookie, missing, broken, expired, password, load and memory. Serial hrtime
measurements show nanoseconds per operation after warmup. Mean reports the
reciprocal of average latency for consecutive rounds within 5%. Repeat any
unstable case. Load times Composer autoload and first ResourceServer lookup
in fresh processes, using seven samples per median. Memory reports live
PHP bytes after GC for every 10,000 warm bearer requests.

The ES256 API uses a preloaded JWKS and fresh, prebuilt proofs. Signature
isolates verification. Grants use an in-memory issuer with Basic client
authentication and S256 for the code. Cookie opens and saves a session.
Password uses the default password service in isolation.
