# Clean up expired SQL records in PHP and Go

Your application decides when to run maintenance. No background worker starts
when you open a store. Expiry checks on reads and single-use grant claims still
work before migration and while the backfill is incomplete.

## Upgrade an existing database

1. Back up the database and test a restore. Check free space for indexes,
   transaction logs and old row versions. Use a separate migration connection
   outside a transaction. Run one migration at a time.
2. In PHP, construct `new Udibo\OAuth2\Store\PdoMaintenance($pdo, $clock)`
   with the store clock and call `$maintenance->migrate()` after installing the
   schemas you use. Run this even on fresh tables to install indexes.
   In Go, call `MigrateExpiry(ctx)` on both `SQLiteAuthRequestStorage` and
   `SQLiteClientCredentialStore` if you use both. Check every returned error.
3. Restart writers on the upgraded library. Existing rows with a null deadline
   remain readable from the original payload. Finish rolling out all writers
   before starting cleanup.
4. Call `$maintenance->backfill(1000)` or `BackfillExpiry(ctx, 1000)` repeatedly
   until the count is zero. In Go run each store for each namespace, using
   the original credential key and the base request store to cover all owners.
   Pause between batches if replication lags. Stop and restart with the same
   configuration at any time. Completed work is stored in the database.
   After old writers stop, do a final pass with a fresh maintenance instance
   to catch inserts behind the scan. Investigate errors before continuing.

PHP adds nullable millisecond deadlines to codes, devices and access tokens.
It indexes each deadline with the primary key, including existing deadlines on
identity sessions, flow tokens and challenges. A separate parent digest index
preserves token exchange chains. A null parent digest means unchecked, an empty
one means no parent. Token cleanup waits for all digests to be checked.
Go indexes deadlines by namespace. A bundle with a refresh token or no expiry
can have a null deadline even after inspection.

PostgreSQL builds indexes concurrently. MySQL and MariaDB request instant
column additions and online index creation with concurrent writes. An engine
that cannot honor these options can reject the operation. Set a short session
lock timeout (for example `SET lock_timeout = '2s'` on PostgreSQL or
`SET SESSION lock_wait_timeout = 2` on MySQL) and retry during a quieter
period if a metadata lock is busy. Rerunning the migration also repairs an
interrupted PostgreSQL index build. Schedule SQLite index creation during a
write maintenance window.

### One million authorization codes

A local run with one million synthetic rows, 64-character keys and fixed JSON
payloads used PHP batches of 1,000 over TCP. Both databases ran on the same
machine. Times are elapsed time, not the time writers were blocked.

| Database | Add column and index | Backfill |
| --- | ---: | ---: |
| PostgreSQL 17 | 4.22 s | 17 min 31 s |
| MySQL 8.4 | 11.76 s | 20 min 28 s |

Measure on a copy of your own data. Payload size, round trips, storage and
concurrent traffic affect both phases.

### Sign-in and refresh while upgrading

A second run scheduled one sign-in and one refresh per second on **each**
database, with independent PHP workers on dedicated PDO connections. They
started before the migration and continued through the last batch. Each
database started with one million synthetic authorization codes and the
legacy token schema. The workers kept their pre-migration connections.
The backfill used batches of 1,000.

| Database and phase | Elapsed | Calls per operation | Longest sign-in | Longest refresh |
| --- | ---: | ---: | ---: | ---: |
| PostgreSQL 17, schema change | 6.60 s | 7 | 475 ms | 311 ms |
| PostgreSQL 17, backfill | 1,097.60 s | 1,098 | 877 ms | 836 ms |
| MySQL 8.4, schema change | 17.01 s | 17 | 267 ms | 73 ms |
| MySQL 8.4, backfill | 981.48 s | 982 | 901 ms | 870 ms |

All calls succeeded and both databases ended with deadlines on all one
million codes. InnoDB recorded one 12 ms row-lock wait across the run.
PostgreSQL reported no deadlocks. We did not measure PostgreSQL lock
waits or metadata lock durations separately.

Sign-in here covers saving and reading a code, exchanging it and reading back
the access token. Refresh covers reading a refresh token and rotating it.
These timings include SQL round trips and application work. They exclude
browser navigation, password entry and the external provider. Each call is
counted in the phase in which it started.

Both databases ran simultaneously on a shared development machine with
other work running. A slow call can include scheduling and I/O delays as
well as lock waits. The maximum is an observation at this load, not a
bound on lock duration. Repeat the measurement with your traffic and
alert on failed calls or latency above your service's normal budget.

## Schedule and verify cleanup

Start hourly with `$maintenance->pruneExpired(500)` or
`PruneExpired(ctx, 500)` per Go store and namespace. Each call returns the
number deleted, up to the limit. Repeat until zero or until the job's time
budget runs out. PHP accepts limits from 1 through 10,000. Use smaller batches
if needed for database parameter limits. Record the count, duration and errors.
Alert if the backlog grows over successive runs. For example, compare
`SELECT COUNT(*) FROM udibo_codes WHERE expires_ms < ?` before and after,
binding the current Unix time in milliseconds. Check for missed backfill with
`SELECT COUNT(*) FROM udibo_codes WHERE expires_ms IS NULL`.
A zero delete count does not prove all legacy rows have been inspected.

PHP can delete expired codes, device sign-ins, identity sessions, flow tokens,
challenges and access-only tokens without descendants. Go can delete expired
pending requests, expired access-only bundles and abandoned empty leases.
Active leases survive. A grant that loses a race with deletion cannot issue
a second token.

## Budget for refresh history

**Refresh history stays forever in this version**, including spent and revoked
credentials and their families. Deleting them could prevent detection of reuse.
Do not run a blanket delete based on access expiry.

For 10,000 active people starting with one pair each and rotating once a day,
budget for 10,000 + 365 × 10,000 = 3,660,000 token rows after a year. At an
assumed 1 KiB per row including indexes that is about 3.49 GiB. Hourly rotation
would mean 87,610,000 rows and about 83.55 GiB. Measure your actual table plus
indexes per row and allow separately for family rows, logs, backups and free space.
