# Identity tests moved to the shared suite

Phase 4 of the shared identity suite deletes per-language tests that only
repeat a scenario in [`identity-scenarios/`](identity-scenarios). This file
maps every deleted test to the scenario ids that now carry its assertions, so a
reviewer can check each one.

A test stays when any of its assertions cannot travel over the harness wire:
type and constructor errors, return values the op does not report, two
instances over one store, which entry an eviction picks (scenarios check only
the documented bounds), and anything else listed in `PORTING.md`.

The coverage floors count the shared suite (Go: the interop run with
`-coverpkg`; TypeScript: `conformance/identity-suite.test.ts`; Rust:
`udibo-oauth2-conformance/tests/identity_suite.rs`, both under
`UDIBO_SHARED_SUITES=1`), so a deletion here cannot hide lost coverage.

Python and Java keep their tests for now. Their ports are still being built,
and their coverage runs do not yet count the shared suite.

## Account lockout

Kept in every language: the threshold test through `recordFailure` (no op calls it), the over-budget race in the order the scenarios do not pin, a reset landing before the threshold attempt's lock, two instances sharing a store, the release return value, constructor and option errors, sweeping and eviction order, and Rust's and Go's own clock and TTL edge cases.

### TypeScript: `typescript/src/identity/lockout.test.ts`

| Deleted test | Scenario |
| --- | --- |
| an expired lock reads unlocked and a new failure starts fresh | `identity.lockout.expired-lock-reads-unlocked-and-counts-fresh` |
| failures during an active lock keep it locked without re-triggering | `identity.lockout.attempts-during-lock-keep-it` |
| reset clears failures and any lock | `identity.lockout.reset-clears` |
| tracks accounts independently | `identity.lockout.accounts-independent` |
| concurrent failures neither lose counts nor double-report justLocked | `identity.lockout.concurrent-reservations` |
| admits exactly maxAttempts of any number of concurrent reservations | `identity.lockout.concurrent-reservations` |
| refuses a reservation against an active lock without moving it | `identity.lockout.attempts-during-lock-keep-it` |
| reports the stored lock end when an over-budget attempt's lock lands before the threshold attempt's | `identity.lockout.over-budget-lock-lands-first` |
| starts a new lock, reported once, after a released attempt undid the last one | `identity.lockout.release-undoes-the-lock-it-created` |
| does not re-lock an account reset while an over-budget attempt was locking it | `identity.lockout.reset-before-lock-does-not-relock` |
| admits the attempt unlocked, without a lock, when its recount's lock is refused too | `identity.lockout.recount-lock-refused-admits-unlocked` |
| drops the lock the released attempt's count created | `identity.lockout.release-undoes-the-lock-it-created` |
| keeps a lock the remaining attempts still reach | `identity.lockout.release-keeps-a-lock-still-reached` |
| leaves an account with no record untouched | `identity.lockout.release-without-record` |
| drops a record idle past its TTL | `identity.lockout.store-ttl` |
| starts a fresh count when a failure arrives after the TTL | `identity.lockout.store-ttl` |
| keeps a record past its TTL while its lock is active | `identity.lockout.store-keeps-locked-record-past-ttl` |
| defaults to a 24-hour TTL | `identity.lockout.store-default-ttl` |
| holds at most maxEntries records | `identity.lockout.store-cap` |
| defaults to a 10,000-record cap | `identity.lockout.store-default-cap` |
| evicts the lock that ends soonest once only locked records remain | `identity.lockout.full-of-locks-evicts-the-soonest-ending-lock` |
| keeps a lock through a flood of failures against other accounts | `identity.lockout.lock-survives-flood` |

### Rust: `rust/crates/udibo-oauth2-identity/src/lockout/tests.rs`

| Deleted test | Scenario |
| --- | --- |
| expired_lock_reads_unlocked_and_new_failure_starts_fresh | `identity.lockout.expired-lock-reads-unlocked-and-counts-fresh` |
| failures_during_active_lock_keep_it_without_retriggering | `identity.lockout.attempts-during-lock-keep-it` |
| reset_clears_failures_and_lock | `identity.lockout.reset-clears` |
| tracks_accounts_independently | `identity.lockout.accounts-independent` |
| concurrent_failures_neither_lose_counts_nor_double_report_just_locked | `identity.lockout.concurrent-reservations` |
| admits_exactly_max_attempts_of_concurrent_reservations | `identity.lockout.concurrent-reservations` |
| refuses_reservation_against_active_lock_without_moving_it | `identity.lockout.attempts-during-lock-keep-it` |
| reports_stored_lock_end_when_over_budget_lock_lands_before_threshold_lock | `identity.lockout.over-budget-lock-lands-first` |
| starts_new_lock_reported_once_after_released_attempt_undid_last_one | `identity.lockout.release-undoes-the-lock-it-created` |
| does_not_relock_account_reset_while_over_budget_attempt_was_locking | `identity.lockout.reset-before-lock-does-not-relock` |
| admits_attempt_unlocked_when_recounts_lock_is_refused_too | `identity.lockout.recount-lock-refused-admits-unlocked` |
| release_drops_lock_released_attempts_count_created | `identity.lockout.release-undoes-the-lock-it-created` |
| release_keeps_lock_remaining_attempts_still_reach | `identity.lockout.release-keeps-a-lock-still-reached` |
| release_leaves_account_with_no_record_untouched | `identity.lockout.release-without-record` |
| memory_store_drops_record_idle_past_its_ttl | `identity.lockout.store-ttl` |
| memory_store_starts_fresh_count_after_ttl | `identity.lockout.store-ttl` |
| memory_store_keeps_record_past_ttl_while_locked | `identity.lockout.store-keeps-locked-record-past-ttl` |
| memory_store_defaults_to_24_hour_ttl | `identity.lockout.store-default-ttl` |
| memory_store_holds_at_most_max_entries | `identity.lockout.store-cap` |
| memory_store_defaults_to_10000_record_cap | `identity.lockout.store-default-cap` |
| memory_store_without_cap_never_evicts_by_count | `identity.lockout.store-unbounded-cap` |
| memory_store_evicts_lock_ending_soonest_once_only_locks_remain | `identity.lockout.full-of-locks-evicts-the-soonest-ending-lock` |
| memory_store_keeps_lock_through_flood_against_other_accounts | `identity.lockout.lock-survives-flood` |
| a_permanent_lock_does_not_overflow_the_clock | `identity.lockout.permanent-lock` |

### Go: `go/identity/lockout_parity_test.go`

| Deleted test | Scenario |
| --- | --- |
| TestLockoutExpiredLockReadsUnlockedAndNewFailureStartsFresh | `identity.lockout.expired-lock-reads-unlocked-and-counts-fresh` |
| TestLockoutFailuresDuringActiveLockKeepItWithoutRetriggering | `identity.lockout.attempts-during-lock-keep-it` |
| TestLockoutResetClearsFailuresAndLock | `identity.lockout.reset-clears` |
| TestLockoutTracksAccountsIndependently | `identity.lockout.accounts-independent` |
| TestLockoutConcurrentFailuresNeitherLoseCountsNorDoubleReportJustLocked | `identity.lockout.concurrent-reservations` |
| TestLockoutAdmitsExactlyMaxAttemptsOfConcurrentReservations | `identity.lockout.concurrent-reservations` |
| TestLockoutRefusesReservationAgainstActiveLockWithoutMovingIt | `identity.lockout.attempts-during-lock-keep-it` |
| TestLockoutReportsStoredLockEndWhenOverBudgetLockLandsBeforeThresholdLock | `identity.lockout.over-budget-lock-lands-first` |
| TestLockoutStartsNewLockReportedOnceAfterReleasedAttemptUndidLastOne | `identity.lockout.release-undoes-the-lock-it-created` |
| TestLockoutDoesNotRelockAccountResetWhileOverBudgetAttemptWasLocking | `identity.lockout.reset-before-lock-does-not-relock` |
| TestLockoutAdmitsAttemptUnlockedWhenRecountsLockIsRefusedToo | `identity.lockout.recount-lock-refused-admits-unlocked` |
| TestLockoutReleaseDropsLockReleasedAttemptsCountCreated | `identity.lockout.release-undoes-the-lock-it-created` |
| TestLockoutReleaseKeepsLockRemainingAttemptsStillReach | `identity.lockout.release-keeps-a-lock-still-reached` |
| TestLockoutReleaseLeavesAccountWithNoRecordUntouched | `identity.lockout.release-without-record` |
| TestMemoryLockoutStoreDropsRecordIdlePastItsTTL | `identity.lockout.store-ttl` |
| TestMemoryLockoutStoreStartsFreshCountAfterTTL | `identity.lockout.store-ttl` |
| TestMemoryLockoutStoreKeepsRecordPastTTLWhileLocked | `identity.lockout.store-keeps-locked-record-past-ttl` |
| TestMemoryLockoutStoreDefaultsTo24HourTTL | `identity.lockout.store-default-ttl` |
| TestMemoryLockoutStoreKeepsRecordsForeverWithTheLongestTTL | `identity.lockout.store-unbounded-ttl` |
| TestMemoryLockoutStoreHoldsAtMostMaxEntries | `identity.lockout.store-cap` |
| TestMemoryLockoutStoreDefaultsTo10000RecordCap | `identity.lockout.store-default-cap` |
| TestMemoryLockoutStoreWithLargestCapNeverEvictsByCount | `identity.lockout.store-unbounded-cap` |
| TestMemoryLockoutStoreEvictsLockEndingSoonestOnceOnlyLocksRemain | `identity.lockout.full-of-locks-evicts-the-soonest-ending-lock` |
| TestMemoryLockoutStoreKeepsLockThroughFloodAgainstOtherAccounts | `identity.lockout.lock-survives-flood` |
| TestLockoutAPermanentLockDoesNotOverflowTheClock | `identity.lockout.permanent-lock` |
| TestLockoutDefaultsToTenAttemptsAndFifteenMinutes | `identity.lockout.defaults` |

## Rate limits

Kept: two limiters over one store, constructor errors, sweeping and eviction order, exact counts under concurrent store increments, a plain-object limiter, a flow with no event seam, no limiter at all, Rust's refusal message, and Go's wrapped cause on a failed check.

### TypeScript: `typescript/src/identity/rate-limit.test.ts`

| Deleted test | Scenario |
| --- | --- |
| allows up to the limit, then blocks within the window | `identity.rate_limit.allows-up-to-limit` |
| starts a fresh window after it elapses | `identity.rate_limit.fresh-window` |
| tracks keys independently and reset() clears one | `identity.rate_limit.keys-independent-and-reset` |
| keeps the bucket map bounded when unique keys flood in | `identity.rate_limit.store-bounded-under-flood` |
| keeps a blocking counter through a unique-key flood | `identity.rate_limit.store-keeps-blocking-counter-under-flood` |
| throws rate_limited with the limiter's retryAfterMs once it blocks | `identity.rate_limit.sign-in-refused-with-retry-after` |
| emits without throwing in log-only mode | `identity.rate_limit.sign-in-log-only` |
| traps a throwing check as rate_limited under enforcement | `identity.rate_limit.store-failure-refuses-without-event` |
| lets the attempt through when the check throws in log-only mode | `identity.rate_limit.store-failure-log-only-admits` |
| preserves an IdentityError the limiter throws itself | `identity.rate_limit.store-identity-error-passes-through`, `identity.rate_limit.store-identity-error-passes-through-log-only` |

### Rust: `rust/crates/udibo-oauth2-identity/src/rate_limit/tests.rs`

| Deleted test | Scenario |
| --- | --- |
| allows_up_to_the_limit_then_blocks_within_the_window | `identity.rate_limit.allows-up-to-limit` |
| starts_a_fresh_window_after_it_elapses | `identity.rate_limit.fresh-window` |
| tracks_keys_independently_and_reset_clears_one | `identity.rate_limit.keys-independent-and-reset` |
| keeps_the_bucket_map_bounded_when_unique_keys_flood_in | `identity.rate_limit.store-bounded-under-flood` |
| keeps_a_blocking_counter_through_a_unique_key_flood | `identity.rate_limit.store-keeps-blocking-counter-under-flood` |
| emits_without_refusing_in_log_only_mode | `identity.rate_limit.sign-in-log-only` |
| refuses_as_rate_limited_when_the_check_fails_under_enforcement | `identity.rate_limit.store-failure-refuses-without-event` |
| lets_the_attempt_through_when_the_check_fails_in_log_only_mode | `identity.rate_limit.store-failure-log-only-admits` |
| keeps_an_identity_error_the_limiter_returns | `identity.rate_limit.store-identity-error-passes-through`, `identity.rate_limit.store-identity-error-passes-through-log-only` |
| a_never_ending_window_does_not_overflow_the_clock | `identity.rate_limit.never-ending-window` |

### Go: `go/identity/rate_limit_parity_test.go`

| Deleted test | Scenario |
| --- | --- |
| TestRateLimiterAllowsUpToTheLimitThenBlocksWithinTheWindow | `identity.rate_limit.allows-up-to-limit` |
| TestRateLimiterStartsAFreshWindowAfterItElapses | `identity.rate_limit.fresh-window` |
| TestRateLimiterTracksKeysIndependentlyAndResetClearsOne | `identity.rate_limit.keys-independent-and-reset` |
| TestRateLimiterDefaultsToTenPerFifteenMinutes | `identity.rate_limit.defaults` |
| TestMemoryRateLimitStoreKeepsTheBucketMapBoundedWhenUniqueKeysFloodIn | `identity.rate_limit.store-bounded-under-flood` |
| TestMemoryRateLimitStoreKeepsABlockingCounterThroughAUniqueKeyFlood | `identity.rate_limit.store-keeps-blocking-counter-under-flood` |
| TestRateLimiterANeverEndingWindowDoesNotOverflowTheClock | `identity.rate_limit.never-ending-window` |
| TestServiceRefusesWithTheLimitersRetryAfterOnceItBlocks | `identity.rate_limit.sign-in-refused-with-retry-after` |
| TestServiceEmitsWithoutRefusingInLogOnlyMode | `identity.rate_limit.sign-in-log-only` |
| TestServiceLetsTheAttemptThroughWhenTheCheckFailsInLogOnlyMode | `identity.rate_limit.store-failure-log-only-admits` |
| TestServiceKeepsAnAccountErrorTheLimiterReturns | `identity.rate_limit.store-identity-error-passes-through`, `identity.rate_limit.store-identity-error-passes-through-log-only` |

