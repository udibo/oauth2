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

## MFA

Kept: the full lifecycle and re-enrollment tests (the old TOTP secret after disable, the secret in the URI), confirmation with no or a replaced pending secret, a TOTP code tried as recovery then as TOTP, disable ordering, the default MFA limit, confirmation refused by the limit, TOTP-success resets, limiter reset failures, stale hashes, concurrent reads before a burn, rollback by restarting enrollment, constructor options and errors, the memory store's own contract, Rust's refusal message, Go's wrapped causes, unknown methods and printed events.

### TypeScript: `typescript/src/identity/mfa/service.test.ts`

| Deleted test | Scenario |
| --- | --- |
| accepts recovery codes in any case and without separators | `identity.mfa.recovery-code-once` |
| ignores a pending secret in verify until enrollment is confirmed | `identity.mfa.pending-secret-is-not-a-factor` |
| rejects a wrong confirmation code and stays unenrolled | `identity.mfa.wrong-confirmation-code` |
| refuses enrollment while an active credential exists | `identity.mfa.start-refused-while-active` |
| rejects the confirmation code if replayed as the first verification | `identity.mfa.confirmation-code-cannot-be-replayed` |
| scopes verification to the requested method | `identity.mfa.method-scoping` |
| does not consume a recovery code when the attempt is scoped to TOTP | `identity.mfa.method-scoping` |
| throws a typed error when regenerating recovery codes without an active enrollment | `identity.mfa.not-enrolled` |
| rate limits verify per user and throws rate_limited when enforcing | `identity.mfa.rate-limit-shared` |
| lets attempts through in log-only protection mode | `identity.mfa.log-only-admits` |
| emits mfa events for the significant outcomes | `identity.mfa.enrollment-lifecycle`, `identity.mfa.totp-verifies-once-per-step`, `identity.mfa.wrong-code-event`, `identity.mfa.recovery-code-once`, `identity.mfa.regenerate-replaces-codes`, `identity.mfa.disable-then-enroll-again` |
| resets the rate-limit window on successful recovery verification | `identity.mfa.success-resets-limit` |
| keeps the old recovery codes when regenerating them fails | `identity.mfa.regenerate-failure-keeps-codes` |
| labels failed verifications with a reason distinguishing replay from a wrong code | `identity.mfa.totp-verifies-once-per-step`, `identity.mfa.wrong-code-event` |
| reports a no-credential failure as invalid on both result and event | `identity.mfa.users-independent` |
| reports enrollment status across none, pending, and active | `identity.mfa.enrollment-lifecycle`, `identity.mfa.disable-then-enroll-again` |

### Rust: `rust/crates/udibo-oauth2-identity/src/mfa/tests/service.rs`

| Deleted test | Scenario |
| --- | --- |
| accepts_recovery_codes_in_any_case_and_without_separators | `identity.mfa.recovery-code-once` |
| ignores_a_pending_secret_in_verify_until_enrollment_is_confirmed | `identity.mfa.pending-secret-is-not-a-factor` |
| rejects_a_wrong_confirmation_code_and_stays_unenrolled | `identity.mfa.wrong-confirmation-code` |
| refuses_enrollment_while_an_active_credential_exists | `identity.mfa.start-refused-while-active` |
| rejects_the_confirmation_code_if_replayed_as_the_first_verification | `identity.mfa.confirmation-code-cannot-be-replayed` |
| scopes_verification_to_the_requested_method | `identity.mfa.method-scoping` |
| does_not_consume_a_recovery_code_when_the_attempt_is_scoped_to_totp | `identity.mfa.method-scoping` |
| rate_limits_verify_per_user_and_throws_rate_limited_when_enforcing | `identity.mfa.rate-limit-shared` |
| lets_attempts_through_in_log_only_protection_mode | `identity.mfa.log-only-admits` |
| emits_mfa_events_for_the_significant_outcomes | `identity.mfa.enrollment-lifecycle`, `identity.mfa.totp-verifies-once-per-step`, `identity.mfa.wrong-code-event`, `identity.mfa.recovery-code-once`, `identity.mfa.regenerate-replaces-codes`, `identity.mfa.disable-then-enroll-again` |
| resets_the_rate_limit_window_on_successful_recovery_verification | `identity.mfa.success-resets-limit` |
| keeps_the_old_recovery_codes_when_regenerating_them_fails | `identity.mfa.regenerate-failure-keeps-codes` |
| labels_failed_verifications_with_a_reason_distinguishing_replay_from_a_wrong_code | `identity.mfa.totp-verifies-once-per-step`, `identity.mfa.wrong-code-event` |
| reports_a_no_credential_failure_as_invalid_on_both_result_and_event | `identity.mfa.users-independent` |
| reports_enrollment_status_across_none_pending_and_active | `identity.mfa.enrollment-lifecycle`, `identity.mfa.disable-then-enroll-again` |

### Go: `go/identity/mfa_parity_test.go`

| Deleted test | Scenario |
| --- | --- |
| TestMFAAcceptsRecoveryCodesInAnyCaseAndWithoutSeparators | `identity.mfa.recovery-code-once` |
| TestMFAIgnoresAPendingSecretUntilEnrollmentIsConfirmed | `identity.mfa.pending-secret-is-not-a-factor` |
| TestMFARefusesTheConfirmationCodeAsTheFirstVerification | `identity.mfa.confirmation-code-cannot-be-replayed` |
| TestMFALogOnlyAdmitsLimitedAttempts | `identity.mfa.log-only-admits` |
| TestMFALeavesARecoveryCodeUsableWhenSpendingItFails | `identity.mfa.spend-failure-keeps-the-recovery-code` |
| TestMFAAcceptsOneOfTwoConcurrentRedemptionsOfARecoveryCode | `identity.mfa.concurrent-recovery-redemption` |
| TestMFAKeepsTheOldRecoveryCodesWhenRegeneratingFails | `identity.mfa.regenerate-failure-keeps-codes` |
| TestMFAEnrollmentCanBeRetriedAfterAFailedConfirmationWrite | `identity.mfa.store-write-failure-on-confirm-allows-retry` |

## Passkeys

Kept: registration challenge reuse and expiry, the limit after the browser step, malformed attestation objects, name truncation, security keys, second-factor lists and bound ceremonies, caller-key throttling, a backup-eligibility change, concurrent counting keys, ML-DSA runtime probes, construction errors, origin configuration and the amr value. Go's passkey tests combine several rules each and also serve as spec probes, so they all stay.

### TypeScript: `typescript/src/identity/passkeys/service.test.ts`

| Deleted test | Scenario |
| --- | --- |
| asks for a discoverable credential without attestation and stores it | `identity.passkeys.registration-options`, `identity.passkeys.register-and-sign-in` |
| ignores an attestation statement the authenticator volunteers | `identity.passkeys.volunteered-attestation-is-ignored` |
| ignores an attestation statement in a format it does not know | `identity.passkeys.volunteered-attestation-is-ignored` |
| excludes the user's existing passkeys under the same relying party | `identity.passkeys.excludes-existing-passkeys` |
| refuses a ceremony finished for a different user | `identity.passkeys.registration-challenge-is-bound-to-its-user` |
| refuses a response created on another origin | `identity.passkeys.registration-client-data-is-checked` |
| refuses an authentication ceremony's challenge | `identity.passkeys.ceremonies-do-not-cross` |
| signs in without an identifier and reports user verification | `identity.passkeys.register-and-sign-in` |
| reports a passkey used without user verification | `identity.passkeys.user-verification-preferred-reports-it` |
| refuses an assertion made for a lookalike origin | `identity.passkeys.origin-must-match-exactly` |
| refuses an unknown credential | `identity.passkeys.unknown-credential` |
| spends the challenge so an assertion cannot be replayed | `identity.passkeys.challenge-is-single-use` |
| refuses an assertion whose signature does not verify | `identity.passkeys.signature-and-key-are-checked` |
| refuses an assertion signed over a different challenge | `identity.passkeys.sign-in-client-data-is-checked` |
| refuses a registration ceremony's challenge for sign-in | `identity.passkeys.ceremonies-do-not-cross` |
| refuses a user handle that does not match the passkey's account | `identity.passkeys.user-handle-must-name-the-owner` |
| accepts an increasing counter and refuses one that goes backwards | `identity.passkeys.sign-count` |
| offers EdDSA, ES256 and RS256 by default | `identity.passkeys.registration-options` |
| refuses a new passkey made with an algorithm it did not offer | `identity.passkeys.algorithms` |

### Rust: `rust/crates/udibo-oauth2-testing/tests/passkey_service.rs`

| Deleted test | Scenario |
| --- | --- |
| asks_for_a_discoverable_credential_without_attestation_and_stores_it | `identity.passkeys.registration-options`, `identity.passkeys.register-and-sign-in` |
| ignores_an_attestation_statement_the_authenticator_volunteers | `identity.passkeys.volunteered-attestation-is-ignored` |
| ignores_an_attestation_statement_in_a_format_it_does_not_know | `identity.passkeys.volunteered-attestation-is-ignored` |
| excludes_the_users_existing_passkeys_under_the_same_relying_party | `identity.passkeys.excludes-existing-passkeys` |
| refuses_a_ceremony_finished_for_a_different_user | `identity.passkeys.registration-challenge-is-bound-to-its-user` |
| refuses_a_response_created_on_another_origin | `identity.passkeys.registration-client-data-is-checked` |
| refuses_an_authentication_ceremonys_challenge | `identity.passkeys.ceremonies-do-not-cross` |
| signs_in_without_an_identifier_and_reports_user_verification | `identity.passkeys.register-and-sign-in` |
| reports_a_passkey_used_without_user_verification | `identity.passkeys.user-verification-preferred-reports-it` |
| refuses_an_assertion_made_for_a_lookalike_origin | `identity.passkeys.origin-must-match-exactly` |
| refuses_an_unknown_credential | `identity.passkeys.unknown-credential` |
| spends_the_challenge_so_an_assertion_cannot_be_replayed | `identity.passkeys.challenge-is-single-use` |
| refuses_an_assertion_whose_signature_does_not_verify | `identity.passkeys.signature-and-key-are-checked` |
| refuses_an_assertion_signed_over_a_different_challenge | `identity.passkeys.sign-in-client-data-is-checked` |
| refuses_a_registration_ceremonys_challenge_for_sign_in | `identity.passkeys.ceremonies-do-not-cross` |
| refuses_a_user_handle_that_does_not_match_the_passkeys_account | `identity.passkeys.user-handle-must-name-the-owner` |
| accepts_an_increasing_counter_and_refuses_one_that_goes_backwards | `identity.passkeys.sign-count` |
| offers_eddsa_es256_and_rs256_by_default | `identity.passkeys.registration-options` |
| refuses_a_new_passkey_made_with_an_algorithm_it_did_not_offer | `identity.passkeys.algorithms` |

## External OIDC provider

Kept: constructor checks, public clients, shared discovery caches, a foreign azp and its opt-out, iss compared exactly and by case, a forged signature, a configured clock tolerance, and Rust's lower-level ID token key tests.

### TypeScript: `typescript/src/identity/external/oidc.test.ts`

| Deleted test | Scenario |
| --- | --- |
| rejects a discovery document whose issuer differs from the configured issuer | `identity.external_oidc.discovery-of-another-issuer` |
| refuses an iss naming another issuer before redeeming the code | `identity.external_oidc.callback-from-another-issuer` |
| refuses a missing iss when discovery advertises the parameter | `identity.external_oidc.callback-without-iss` |
| accepts a missing iss when discovery does not advertise the parameter | `identity.external_oidc.iss-optional-when-not-advertised` |
| refuses an unsecured (alg none) id_token without fetching keys | `identity.external_oidc.unsecured-id-token` |
| refetches the keys at most once per interval for an unknown kid | `identity.external_oidc.unknown-kid-refetch-is-bounded` |
| fails closed when the keys cannot be fetched | `identity.external_oidc.jwks-unavailable` |
| checks at_hash against the access token when present | `identity.external_oidc.wrong-at-hash`, `identity.external_oidc.right-at-hash` |
| refuses iat and nbf further ahead than the clock tolerance | `identity.external_oidc.issued-at-tolerance`, `identity.external_oidc.not-before-tolerance` |

### Rust: `rust/crates/udibo-oauth2-identity/src/external/oidc/tests.rs`

| Deleted test | Scenario |
| --- | --- |
| rejects_a_discovery_document_whose_issuer_differs_from_the_configured_issuer | `identity.external_oidc.discovery-of-another-issuer` |
| refuses_an_iss_naming_another_issuer_before_redeeming_the_code | `identity.external_oidc.callback-from-another-issuer` |
| refuses_a_missing_iss_when_discovery_advertises_the_parameter | `identity.external_oidc.callback-without-iss` |
| accepts_a_missing_iss_when_discovery_does_not_advertise_the_parameter | `identity.external_oidc.iss-optional-when-not-advertised` |
| checks_at_hash_against_the_access_token_when_present | `identity.external_oidc.wrong-at-hash`, `identity.external_oidc.right-at-hash` |


## External GitHub provider

Kept: an attempt with no PKCE verifier, the S256 challenge checked against the verifier, the token request's accept header and the raw email list, malformed /user/emails entries, user ids given as decimal text and the other non-integer forms, and every error message check.

### TypeScript: `typescript/src/identity/external/github.test.ts`

| Deleted test | Scenario |
| --- | --- |
| reports emailVerified false when the primary email is unverified | `identity.external_github.unverified-primary-email` |
| falls back to the public profile email, unverified, when /user/emails is unavailable | `identity.external_github.emails-unavailable` |
| falls back to the public email when /user/emails returns a non-array body | `identity.external_github.emails-not-a-list` |
| does not request the email list when the user cannot be read | `identity.external_github.user-error` |
| refuses a callback iss other than https://github.com before redeeming the code | `identity.external_github.iss-from-another-issuer` |

### Rust: `rust/crates/udibo-oauth2-identity/src/external/github/tests.rs`

| Deleted test | Scenario |
| --- | --- |
| prefers_a_verified_address_then_the_first_when_none_is_primary | `identity.external_github.first-verified-without-primary`, `identity.external_github.only-unverified-emails` |
| reports_email_verified_false_when_the_primary_email_is_unverified | `identity.external_github.unverified-primary-email` |
| falls_back_to_the_public_profile_email_unverified_when_user_emails_is_unavailable | `identity.external_github.emails-unavailable` |
| falls_back_to_the_public_email_when_user_emails_returns_a_non_array_body | `identity.external_github.emails-not-a-list` |
| refuses_a_user_without_an_id | `identity.external_github.user-without-id` |
| does_not_request_the_email_list_when_the_user_cannot_be_read | `identity.external_github.user-error` |
| refuses_a_callback_iss_other_than_github_before_redeeming_the_code | `identity.external_github.iss-from-another-issuer` |


## External Discord provider

Kept: the other non-hash avatar forms, and every error message check.

### TypeScript: `typescript/src/identity/external/discord.test.ts`

| Deleted test | Scenario |
| --- | --- |
| builds the profile from /users/@me and exchanges via client_secret_post | `identity.external_discord.signs-in` |
| falls back to the username when global_name is absent | `identity.external_discord.username-and-animated-avatar` |
| reports emailVerified false when Discord has not verified the email | `identity.external_discord.username-and-animated-avatar` |
| uses an animated avatar's gif extension | `identity.external_discord.username-and-animated-avatar` |

### Rust: `rust/crates/udibo-oauth2-identity/src/external/oauth2/tests.rs`

| Deleted test | Scenario |
| --- | --- |
| builds_the_profile_from_users_me_and_exchanges_via_client_secret_post | `identity.external_discord.signs-in` |
| falls_back_to_the_username_when_global_name_is_absent | `identity.external_discord.username-and-animated-avatar` |
| reports_email_verified_false_when_discord_has_not_verified_the_email | `identity.external_discord.username-and-animated-avatar` |
| uses_an_animated_avatars_gif_extension | `identity.external_discord.username-and-animated-avatar` |


## External Google provider

Kept: name, given and family name and picture mapping, Basic client authentication, email_verified absent or false, UserInfo merging, callback iss checks, and every error message check.

### TypeScript: `typescript/src/identity/external/google.test.ts`

| Deleted test | Scenario |
| --- | --- |
| accepts a cross-client azp when the config opts out of the check | `identity.external_google.cross-client-identity` |

### Rust: `rust/crates/udibo-oauth2-identity/src/external/oidc/tests.rs`

| Deleted test | Scenario |
| --- | --- |
| accepts_a_cross_client_azp_when_the_config_opts_out_of_the_check | `identity.external_google.cross-client-identity` |


## External Apple provider

Kept: form_post scopes, the raw private-relay flag, signature and segment failures, audience, azp, expiry and algorithm refusals (each checks its message), header kid and alg handling, JWKS caching, an injected client-secret source, and a callback iss from another issuer (checks its message).

### TypeScript: `typescript/src/identity/external/apple.test.ts`

| Deleted test | Scenario |
| --- | --- |
| exchanges the code and returns a JWKS-verified profile | `identity.external_apple.signs-in` |
| rejects a replayed id_token with a mismatched nonce | `identity.external_apple.nonce-mismatch` |
| accepts the callback without iss, which Apple does not advertise | `identity.external_apple.signs-in` |
| accepts an iss of https://appleid.apple.com | `identity.external_apple.callback-iss-accepted` |

### Rust: `rust/crates/udibo-oauth2-identity/src/external/apple/tests.rs`

| Deleted test | Scenario |
| --- | --- |
| leaves_response_mode_off_when_no_scope_is_requested | `identity.external_apple.no-scopes-no-form-post` |
| exchanges_the_code_and_returns_a_jwks_verified_profile | `identity.external_apple.signs-in` |
| rejects_a_replayed_id_token_with_a_mismatched_nonce | `identity.external_apple.nonce-mismatch` |
| accepts_the_callback_without_iss_which_apple_does_not_advertise | `identity.external_apple.signs-in` |
| accepts_an_iss_of_appleid_apple_com | `identity.external_apple.callback-iss-accepted` |


## External generic OAuth 2.0 provider

Kept: protocol parameters checked against a given verifier, construction errors with their messages, loopback hosts in upper case, the empty raw profile, the iss checks that assert a message, and an iss equal to the configured issuer.

### TypeScript: `typescript/src/identity/external/oauth2.test.ts`

| Deleted test | Scenario |
| --- | --- |
| compares reserved names exactly, so a differently-cased name is sent as given | `identity.external_oauth2.reserved-names-compared-exactly` |
| accepts a missing iss unless the provider is configured as sending it | `identity.external_oauth2.iss-optional-unless-required` |

### Rust: `rust/crates/udibo-oauth2-identity/src/external/oauth2/tests.rs`

| Deleted test | Scenario |
| --- | --- |
| compares_reserved_names_exactly | `identity.external_oauth2.reserved-names-compared-exactly` |
| accepts_a_missing_iss_unless_the_provider_is_configured_as_sending_it | `identity.external_oauth2.iss-optional-unless-required` |


## Sign-in links, sign-in codes and mail flows

Kept: link and message URLs, padded addresses and links minted without one, bindings passed in other forms (empty, the binding itself) and bound links that expired or were spent, link lifetimes set per call, throttling and log-only mode, the shared code window, delivery and store failures that check return values, address stamping, verification with an empty session or another real account's session, and concurrent resets.

### TypeScript: `typescript/src/identity/service.test.ts`

| Deleted test | Scenario |
| --- | --- |
| consumeSignInLink redeems a bound link in the browser holding its nonce | `identity.signin_link.bound-link-needs-its-browser` |
| consumeSignInLink redeems a link minted without a binding unless one is required | `identity.signin_link.require-binding-refuses-unbound` |
| requestSignInLink for an unknown email resolves identically but sends nothing | `identity.signin_link.request-answers-every-account-the-same` |
| consumeSignInLink distinguishes expired from invalid | `identity.signin_link.unknown-token-is-invalid`, `identity.signin_link.link-expires` |
| requestSignInCode delivers a code that verifySignInCode redeems once | `identity.signin_code.signs-in-once` |
| requestSignInCode for an unknown email resolves identically but sends nothing | `identity.signin_code.request-answers-every-account-the-same` |
| verifySignInCode for an unknown email reports plain invalid | `identity.signin_code.unknown-email-is-invalid` |
| locks the code after the wrong-attempt budget and reports expiry | `identity.signin_code.wrong-guesses-lock-the-code`, `identity.signin_code.code-expires` |
| re-requesting a sign-in code invalidates the outstanding one | `identity.signin_code.new-code-replaces-the-old` |
| refuses a sign-in link issued before the reset | `identity.signin_link.password-reset-voids-links` |
| refuses a sign-in code issued before the reset | `identity.signin_code.password-reset-voids-codes` |
| verifyEmail reports an expired token distinctly | `identity.mail.verification-link-expires` |

### Rust: `rust/crates/udibo-oauth2-identity/src/service/tests/passwordless.rs`

| Deleted test | Scenario |
| --- | --- |
| consume_sign_in_link_redeems_a_bound_link_in_the_browser_holding_its_nonce | `identity.signin_link.bound-link-needs-its-browser` |
| consume_sign_in_link_redeems_a_link_minted_without_a_binding_unless_one_is_required | `identity.signin_link.require-binding-refuses-unbound` |
| request_sign_in_link_for_an_unknown_email_resolves_identically_but_sends_nothing | `identity.signin_link.request-answers-every-account-the-same` |
| consume_sign_in_link_distinguishes_expired_from_invalid | `identity.signin_link.unknown-token-is-invalid`, `identity.signin_link.link-expires` |
| request_sign_in_code_delivers_a_code_that_verify_redeems_once | `identity.signin_code.signs-in-once` |
| request_sign_in_code_for_an_unknown_email_resolves_identically_but_sends_nothing | `identity.signin_code.request-answers-every-account-the-same` |
| verify_sign_in_code_for_an_unknown_email_reports_plain_invalid | `identity.signin_code.unknown-email-is-invalid` |
| locks_the_code_after_the_wrong_attempt_budget_and_reports_expiry | `identity.signin_code.wrong-guesses-lock-the-code`, `identity.signin_code.code-expires` |
| re_requesting_a_sign_in_code_invalidates_the_outstanding_one | `identity.signin_code.new-code-replaces-the-old` |

### Rust: `rust/crates/udibo-oauth2-identity/src/service/tests/mailed.rs`

| Deleted test | Scenario |
| --- | --- |
| reset_refuses_a_sign_in_link_issued_before_the_reset | `identity.signin_link.password-reset-voids-links` |
| reset_refuses_a_sign_in_code_issued_before_the_reset | `identity.signin_code.password-reset-voids-codes` |

### Rust: `rust/crates/udibo-oauth2-identity/src/service/tests/basics.rs`

| Deleted test | Scenario |
| --- | --- |
| verify_email_reports_an_expired_token_distinctly | `identity.mail.verification-link-expires` |


## Sign-up and password sign-in

Kept: policy limits on long passwords, non-string passwords, empty identifiers, the equalizing hash, rehash and imported-hash upgrades, identifier normalization hooks, and every resolver test, since each checks a return value, a call the resolver received, a log line or a setup the harness resolver modes do not build.

### TypeScript: `typescript/src/identity/service.test.ts`

| Deleted test | Scenario |
| --- | --- |
| signUp creates a user, signIn verifies credentials | `identity.service.sign-in-by-login-or-email`, `identity.service.wrong-password-refused`, `identity.service.weak-password-refused` |
| emits sign_up and sign_in.succeeded | `identity.service.sign-in-by-login-or-email` |
| emits sign_in.failed with the failure reason | `identity.service.weak-password-refused`, `identity.service.wrong-password-refused` |

### Rust: `rust/crates/udibo-oauth2-identity/src/service/tests/basics.rs`

| Deleted test | Scenario |
| --- | --- |
| sign_up_creates_a_user_and_sign_in_verifies_credentials | `identity.service.sign-in-by-login-or-email`, `identity.service.wrong-password-refused`, `identity.service.weak-password-refused` |

### Rust: `rust/crates/udibo-oauth2-identity/src/service/tests/events.rs`

| Deleted test | Scenario |
| --- | --- |
| emits_sign_up_and_sign_in_succeeded | `identity.service.sign-in-by-login-or-email` |
| emits_sign_in_failed_with_the_failure_reason | `identity.service.weak-password-refused`, `identity.service.wrong-password-refused` |

