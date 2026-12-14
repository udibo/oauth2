# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Shared contracts for identity storage adapters.
      module Contracts
        # Check the rate-limit-store contract against a fresh adapter per case.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.rate_limit_store { Udibo::OAuth2::Identity::MemoryRateLimitStore.new }
        def self.rate_limit_store(&)
          hit = ->(store, key = "a", now = 1) { store.increment(key, now_ms: now, window_ms: 10) }
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:rate-limit-store/increment/opens-window-count-1-ends]" => lambda do |store|
              hit.call(store) == { count: 1, reset_at_ms: 11 }
            end,
            "[contract:rate-limit-store/increment/counts-up-within-window-without]" => lambda do |store|
              hit.call(store)
              hit.call(store, "a", 9) == { count: 2, reset_at_ms: 11 }
            end,
            "[contract:rate-limit-store/increment/opens-fresh-window-once-previous]" => lambda do |store|
              hit.call(store)
              hit.call(store, "a", 11) == { count: 1, reset_at_ms: 21 }
            end,
            "[contract:rate-limit-store/increment/counts-each-key-own]" => lambda do |store|
              hit.call(store)
              hit.call(store, "b")[:count] == 1 && hit.call(store)[:count] == 2
            end,
            "[contract:rate-limit-store/increment/gives-every-concurrent-hit-own]" => lambda do |store|
              race { hit.call(store)[:count] }.sort == (1..8).to_a
            end,
            "[contract:rate-limit-store/reset/sends-key-back-fresh-window]" => lambda do |store|
              hit.call(store)
              store.reset("a")
              hit.call(store, "a", 5) == { count: 1, reset_at_ms: 15 }
            end,
            "[contract:rate-limit-store/reset/clears-only-key-given]" => lambda do |store|
              hit.call(store)
              hit.call(store, "b")
              store.reset("b")
              hit.call(store)[:count] == 2
            end,
            "[contract:rate-limit-store/reset/no-op-key-no-counter]" => lambda do |store|
              store.reset("missing")
              hit.call(store)[:count] == 1
            end
          }
          checked_cases(checks, &)
        end

        # Check the lockout-store contract against a fresh adapter per case.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.lockout_store { Udibo::OAuth2::Identity::MemoryLockoutStore.new }
        def self.lockout_store(&)
          read = ->(store, user = "a") { store.get(user, now_ms: 1) }
          add = ->(store, user = "a") { store.increment(user, now_ms: 1) }
          set = ->(store, count, deadline = nil) { store.set("a", failures: count, locked_until_ms: deadline) }
          lock = lambda { |store, count = 2, deadline = 10|
            store.lock("a", failures: count, locked_until_ms: deadline, now_ms: 1)
          }
          release = ->(store) { store.release("a", max_attempts: 2, now_ms: 1) }
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:lockout-store/get/returns-undefined-account-no-record]" => lambda do |store|
              read.call(store).nil?
            end,
            "[contract:lockout-store/increment/records-first-failure]" => lambda do |store|
              add.call(store) == { failures: 1, locked_until_ms: nil }
            end,
            "[contract:lockout-store/increment/adds-failure-per-call]" => lambda do |store|
              3.times { add.call(store) }
              read.call(store)[:failures] == 3
            end,
            "[contract:lockout-store/increment/counts-each-account-own]" => lambda do |store|
              add.call(store)
              add.call(store, "b")[:failures] == 1 && add.call(store)[:failures] == 2
            end,
            "[contract:lockout-store/increment/keeps-active-lock-counting-failure]" => lambda do |store|
              set.call(store, 2, 10)
              add.call(store) == { failures: 3, locked_until_ms: 10 }
            end,
            "[contract:lockout-store/increment/starts-fresh-count-once-lock]" => lambda do |store|
              set.call(store, 2, 1)
              add.call(store) == { failures: 1, locked_until_ms: nil }
            end,
            "[contract:lockout-store/increment/gives-every-concurrent-failure-own]" => lambda do |store|
              race { add.call(store)[:failures] }.sort == (1..8).to_a
            end,
            "[contract:lockout-store/increment/gives-every-concurrent-attempt-against]" => lambda do |store|
              set.call(store, 2, 10)
              rows = race { add.call(store) }
              rows.map { |row| row[:failures] }.sort == (3..10).to_a && rows.all? { |row| row[:locked_until_ms] == 10 }
            end,
            "[contract:lockout-store/set/persists-record-given]" => lambda do |store|
              set.call(store, 3, 10)
              read.call(store) == { failures: 3, locked_until_ms: 10 }
            end,
            "[contract:lockout-store/set/replaces-record-was-already-there]" => lambda do |store|
              set.call(store, 1, 10)
              set.call(store, 2)
              read.call(store) == { failures: 2, locked_until_ms: nil }
            end,
            "[contract:lockout-store/lock/locks-account-count-stands-keeping]" => lambda do |store|
              set.call(store, 2)
              lock.call(store) == 10 && read.call(store) == { failures: 2, locked_until_ms: 10 }
            end,
            "[contract:lockout-store/lock/locks-later-attempts-counted-past]" => lambda do |store|
              set.call(store, 3)
              lock.call(store) == 10 && read.call(store)[:failures] == 3
            end,
            "[contract:lockout-store/lock/leaves-active-locks-end-alone]" => lambda do |store|
              set.call(store, 3, 8)
              lock.call(store) == 8 && read.call(store)[:locked_until_ms] == 8
            end,
            "[contract:lockout-store/lock/gives-concurrent-locks-end]" => lambda do |store|
              set.call(store, 2)
              ends = race { |index| lock.call(store, 2, index + 5) }
              ends.uniq == [read.call(store)[:locked_until_ms]] && !ends.first.nil?
            end,
            "[contract:lockout-store/lock/replaces-lock-has-expired]" => lambda do |store|
              set.call(store, 2, 1)
              lock.call(store) == 10 && read.call(store)[:locked_until_ms] == 10
            end,
            "[contract:lockout-store/lock/refuses-once-account-was-cleared]" => lambda do |store|
              set.call(store, 2)
              store.clear("a")
              lock.call(store).nil? && read.call(store).nil?
            end,
            "[contract:lockout-store/lock/refuses-once-fresh-count-started]" => lambda do |store|
              set.call(store, 2)
              store.clear("a")
              add.call(store)
              lock.call(store).nil? && read.call(store)[:locked_until_ms].nil?
            end,
            "[contract:lockout-store/lock/locks-only-account-given]" => lambda do |store|
              add.call(store, "b")
              set.call(store, 2)
              lock.call(store)
              read.call(store, "b")[:locked_until_ms].nil?
            end,
            "[contract:lockout-store/release/takes-back-counted-attempt]" => lambda do |store|
              set.call(store, 3)
              release.call(store)
              read.call(store)[:failures] == 2
            end,
            "[contract:lockout-store/release/leaves-no-count-behind-last]" => lambda do |store|
              add.call(store)
              release.call(store)
              read.call(store).nil?
            end,
            "[contract:lockout-store/release/never-takes-count-below-zero]" => lambda do |store|
              release.call(store)
              add.call(store)[:failures] == 1
            end,
            "[contract:lockout-store/release/drops-lock-once-count-falls]" => lambda do |store|
              set.call(store, 2, 10)
              release.call(store)
              read.call(store) == { failures: 1, locked_until_ms: nil }
            end,
            "[contract:lockout-store/release/keeps-lock-count-still-reaches]" => lambda do |store|
              set.call(store, 3, 10)
              release.call(store)
              read.call(store) == { failures: 2, locked_until_ms: 10 }
            end,
            "[contract:lockout-store/release/takes-back-exactly-attempt-per]" => lambda do |store|
              set.call(store, 8)
              race { |index| index.even? ? add.call(store) : release.call(store) }
              read.call(store)[:failures] == 8
            end,
            "[contract:lockout-store/release/takes-back-attempt-per-concurrent]" => lambda do |store|
              set.call(store, 10)
              race { release.call(store) }
              read.call(store)[:failures] == 2
            end,
            "[contract:lockout-store/release/leaves-record-whose-lock-has]" => lambda do |store|
              set.call(store, 2, 1)
              release.call(store)
              read.call(store) == { failures: 2, locked_until_ms: 1 }
            end,
            "[contract:lockout-store/release/releases-only-account-given]" => lambda do |store|
              add.call(store, "b")
              add.call(store)
              release.call(store)
              read.call(store, "b")[:failures] == 1
            end,
            "[contract:lockout-store/clear/drops-accounts-failures-lock]" => lambda do |store|
              set.call(store, 2, 10)
              store.clear("a")
              read.call(store).nil?
            end,
            "[contract:lockout-store/clear/clears-only-account-given]" => lambda do |store|
              add.call(store, "b")
              add.call(store)
              store.clear("a")
              read.call(store, "b")[:failures] == 1
            end,
            "[contract:lockout-store/clear/no-op-account-no-record]" => lambda do |store|
              store.clear("a")
              read.call(store).nil?
            end
          }
          checked_cases(checks, &)
        end

        # Check the mfa-store contract against a fresh adapter per case.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.mfa_store { Udibo::OAuth2::Identity::MemoryMfaStore.new }
        def self.mfa_store(&)
          # @type var empty: Array[Udibo::OAuth2::Secret]
          empty = []
          empty.freeze
          first = Secret.new("first")
          other = Secret.new("other")
          activate = lambda do |store|
            store.stage("a", first)
            store.confirm("a", first, 1, empty)
          end
          claim = ->(store, step = 2) { store.advance("a", first, step) }
          codes = ->(store) { store.rotate_recovery("a", [first, other]) }
          burn = ->(store) { store.spend_recovery("a", first) }
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:mfa-store/gettotp-setpendingtotp/returns-undefined-user-no-record]" => lambda do |store|
              store.get("a").nil?
            end,
            "[contract:mfa-store/gettotp-setpendingtotp/stores-pending-secret-without-activating]" => lambda do |store|
              store.stage("a", first)
              store.get("a") == { pending: first }
            end,
            "[contract:mfa-store/gettotp-setpendingtotp/replaces-previous-pending-secret]" => lambda do |store|
              store.stage("a", first)
              store.stage("a", other)
              store.get("a")[:pending] == other
            end,
            "[contract:mfa-store/gettotp-setpendingtotp/keeps-active-credential-new-enrollment]" => lambda do |store|
              activate.call(store)
              store.stage("a", other)
              store.get("a")[:secret] == first
            end,
            "[contract:mfa-store/gettotp-setpendingtotp/keeps-each-users-record-separate]" => lambda do |store|
              store.stage("a", first)
              store.stage("b", other)
              store.get("b")[:pending] == other && store.get("a")[:pending] == first
            end,
            "[contract:mfa-store/activatetotp/promotes-matching-pending-secret-clears]" => lambda do |store|
              activate.call(store) && store.get("a") == { secret: first, step: 1 }
            end,
            "[contract:mfa-store/activatetotp/refuses-user-has-no-pending]" => lambda do |store|
              !store.confirm("a", first, 1, empty)
            end,
            "[contract:mfa-store/activatetotp/refuses-secret-newer-enrollment-replaced]" => lambda do |store|
              store.stage("a", first)
              store.stage("a", other)
              !store.confirm("a", first, 1, empty) && store.get("a")[:pending] == other
            end,
            "[contract:mfa-store/activatetotp/activates-exactly-n-concurrent-confirmations]" => lambda do |store|
              store.stage("a", first)
              race { store.confirm("a", first, 1, empty) }.count(true) == 1
            end,
            "[contract:mfa-store/activatetotp/activates-exactly-two-concurrent-enrollments]" => lambda do |store|
              results = race(count: 2) do |index|
                secret = [first, other].fetch(index)
                store.stage("a", secret, require_inactive: true) && store.confirm("a", secret, 1, empty)
              end
              results.count(true) == 1
            end,
            "[contract:mfa-store/cleartotp/removes-active-credential-any-pending]" => lambda do |store|
              activate.call(store)
              store.stage("a", other)
              store.disable("a")
              store.get("a").nil?
            end,
            "[contract:mfa-store/cleartotp/no-op-user-no-record]" => lambda do |store|
              store.disable("a")
              store.get("a").nil?
            end,
            "[contract:mfa-store/advancelaststep/advances-higher-step]" => lambda do |store|
              activate.call(store)
              claim.call(store) && store.get("a")[:step] == 2
            end,
            "[contract:mfa-store/advancelaststep/refuses-step-already-spent]" => lambda do |store|
              activate.call(store)
              !claim.call(store, 1)
            end,
            "[contract:mfa-store/advancelaststep/refuses-earlier-step-leaving-guard]" => lambda do |store|
              activate.call(store)
              !claim.call(store, 0) && store.get("a")[:step] == 1
            end,
            "[contract:mfa-store/advancelaststep/refuses-user-no-record]" => lambda do |store|
              !claim.call(store)
            end,
            "[contract:mfa-store/advancelaststep/admits-exactly-n-concurrent-claims]" => lambda do |store|
              activate.call(store)
              race { claim.call(store) }.count(true) == 1
            end,
            "[contract:mfa-store/advancelaststep/never-regresses-under-concurrent-claims]" => lambda do |store|
              activate.call(store)
              race { |index| claim.call(store, index + 2) }
              store.get("a")[:step] == 9
            end,
            "[contract:mfa-store/recovery-hashes-user/reads-none-redeems-none]" => lambda do |store|
              store.recovery_hashes("a").empty? && burn.call(store).nil?
            end,
            "[contract:mfa-store/recovery-hashes/returns-empty-list-user-none]" => lambda do |store|
              activate.call(store)
              store.recovery_hashes("a").empty?
            end,
            "[contract:mfa-store/recovery-hashes/replaces-stored-set-exactly]" => lambda do |store|
              codes.call(store)
              store.rotate_recovery("a", [other])
              store.recovery_hashes("a") == [other]
            end,
            "[contract:mfa-store/recovery-hashes/clears-set-given-empty-list]" => lambda do |store|
              codes.call(store)
              store.rotate_recovery("a", empty)
              store.recovery_hashes("a").empty?
            end,
            "[contract:mfa-store/recovery-hashes/keeps-each-users-codes-separate]" => lambda do |store|
              codes.call(store)
              store.rotate_recovery("b", [first])
              store.recovery_hashes("a") == [first, other]
            end,
            "[contract:mfa-store/recovery-hashes/burns-consumed-hash-refuses-afterwards]" => lambda do |store|
              codes.call(store)
              burn.call(store) == 1 && burn.call(store).nil? && store.recovery_hashes("a") == [other]
            end,
            "[contract:mfa-store/recovery-hashes/refuses-hash-was-never-stored]" => lambda do |store|
              store.rotate_recovery("a", [other])
              burn.call(store).nil? && store.recovery_hashes("a") == [other]
            end,
            "[contract:mfa-store/recovery-hashes/burns-code-exactly-n-concurrent]" => lambda do |store|
              codes.call(store)
              race { burn.call(store) }.compact == [1]
            end,
            "[contract:mfa-store/recovery-hashes/burns-both-codes-two-different]" => lambda do |store|
              codes.call(store)
              race(count: 2) { |index| store.spend_recovery("a", [first, other].fetch(index)) }.sort == [0, 1]
            end
          }
          checked_cases(checks, &)
        end

        # Check the token-flow-store contract against a fresh adapter per case.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.token_flow_store { Udibo::OAuth2::Identity::MemoryTokenFlowStore.new }
        def self.token_flow_store(&)
          row = { digest: "one", purpose: "reset", subject: "a", email: "a@example.org", expires_at_ms: 10 }.freeze
          newer = row.merge(digest: "two").freeze
          another = row.merge(digest: "three", subject: "b").freeze
          verify = row.merge(digest: "four", purpose: "verify").freeze
          save = ->(store) { store.save(row) }
          claim = ->(store) { store.mark_consumed("one", now_ms: 1) }
          drop = ->(store) { store.delete_by_subject("a", "reset") }
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:token-flow-store/save-get/returns-null-unknown-token-hash]" => lambda do |store|
              store.get("absent").nil?
            end,
            "[contract:token-flow-store/save-get/round-trips-every-field-saved]" => lambda do |store|
              save.call(store)
              store.get("one") == row
            end,
            "[contract:token-flow-store/save-get/returns-expired-record-rather-than]" => lambda do |store|
              expired = row.merge(expires_at_ms: 0)
              store.save(expired)
              store.get("one") == expired
            end,
            "[contract:token-flow-store/save-get/keeps-records-different-hashes-independent]" => lambda do |store|
              save.call(store)
              store.save(newer)
              store.get("one") == row && store.get("two") == newer
            end,
            "[contract:token-flow-store/markconsumed/claims-live-record-stamps]" => lambda do |store|
              save.call(store)
              claim.call(store) && store.get("one") == row.merge(consumed_at_ms: 1)
            end,
            "[contract:token-flow-store/markconsumed/refuses-record-already-consumed-keeping]" => lambda do |store|
              save.call(store)
              claim.call(store)
              !store.mark_consumed("one", now_ms: 2) && store.get("one")[:consumed_at_ms] == 1
            end,
            "[contract:token-flow-store/markconsumed/refuses-unknown-token-hash]" => lambda do |store|
              !claim.call(store)
            end,
            "[contract:token-flow-store/markconsumed/claims-token-exactly-n-concurrent]" => lambda do |store|
              save.call(store)
              race { claim.call(store) }.count(true) == 1
            end,
            "[contract:token-flow-store/markconsumed/claims-both-tokens-two-different]" => lambda do |store|
              save.call(store)
              store.save(newer)
              race(count: 2) { |index| store.mark_consumed(%w[one two].fetch(index), now_ms: 1) }.all?
            end,
            "[contract:token-flow-store/replacepending/replaces-pairs-pending-records-new]" => lambda do |store|
              save.call(store)
              store.replace_pending(newer)
              store.get("one").nil? && store.get("two") == newer
            end,
            "[contract:token-flow-store/replacepending/round-trips-every-field-new]" => lambda do |store|
              store.replace_pending(row)
              store.get("one") == row
            end,
            "[contract:token-flow-store/replacepending/keeps-consumed-records-other-subjects]" => lambda do |store|
              save.call(store)
              claim.call(store)
              store.save(another)
              store.save(verify)
              store.replace_pending(newer)
              store.get("one")[:consumed_at_ms] == 1 && store.get("three") == another && store.get("four") == verify
            end,
            "[contract:token-flow-store/replacepending/leaves-exactly-n-concurrent-replacements]" => lambda do |store|
              race { |index| store.replace_pending(row.merge(digest: index.to_s)) }
              8.times.one? { |index| store.get(index.to_s) }
            end,
            "[contract:token-flow-store/deletebysubject/drops-pending-tokens]" => lambda do |store|
              save.call(store)
              store.save(newer)
              drop.call(store)
              store.get("one").nil? && store.get("two").nil?
            end,
            "[contract:token-flow-store/deletebysubject/leaves-other-subjects-other-purposes]" => lambda do |store|
              store.save(another)
              store.save(verify)
              drop.call(store)
              store.get("three") == another && store.get("four") == verify
            end,
            "[contract:token-flow-store/deletebysubject/no-op-pair-has-no]" => lambda do |store|
              drop.call(store)
              store.get("one").nil?
            end,
            "[contract:token-flow-store/deletebysubject/keeps-already-consumed-record-so]" => lambda do |store|
              save.call(store)
              claim.call(store)
              drop.call(store)
              store.get("one")[:consumed_at_ms] == 1
            end
          }
          checked_cases(checks, &)
        end

        # Check a one-code-per-address store by default. Set one_active_code to
        # false for the additional cases specific to adapters retaining history.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.otp_store { Udibo::OAuth2::Identity::MemoryOtpStore.new }
        def self.otp_store(one_active_code: true, &factory)
          require "udibo/oauth2/identity"
          row = { id: "one", email: "a", purpose: "signin", created_at_ms: 1, expires_at_ms: 10, attempts: 0,
                  max_attempts: 5, digest: Secret.new("first") }.freeze
          newer = row.merge(id: "two", created_at_ms: 2).freeze
          another = row.merge(id: "three", email: "b").freeze
          other = row.merge(id: "four", purpose: "verify").freeze
          add = ->(store) { store.create(row) }
          both = lambda do |store|
            store.create(row)
            store.create(newer)
          end
          read = ->(store) { store.find_active("a", "signin") }
          claim = ->(store) { store.consume("one", now_ms: 2) }
          attempt = ->(store) { store.record_attempt("one") }
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:otp-store/create-findactive/returns-null-pair-has-no]" => lambda do |store|
              read.call(store).nil?
            end,
            "[contract:otp-store/create-findactive/round-trips-every-field-created]" => lambda do |store|
              add.call(store)
              read.call(store) == row
            end,
            "[contract:otp-store/create-findactive/returns-most-recently-created-active]" => lambda do |store|
              both.call(store)
              read.call(store) == newer
            end,
            "[contract:otp-store/create-findactive/replaces-pairs-active-code]" => lambda do |store|
              both.call(store)
              !claim.call(store) && read.call(store) == newer
            end,
            "[contract:otp-store/create-findactive/store-keeping-code-per-pair]" => lambda do |store|
              store.create(newer)
              add.call(store)
              read.call(store) == row
            end,
            "[contract:otp-store/create-findactive/returns-greatest-createdat-not-last]" => lambda do |store|
              store.create(newer)
              add.call(store)
              read.call(store) == newer
            end,
            "[contract:otp-store/create-findactive/returns-expired-record-rather-than]" => lambda do |store|
              expired = row.merge(expires_at_ms: 0)
              store.create(expired)
              read.call(store) == expired
            end,
            "[contract:otp-store/create-findactive/scopes-lookups-email-purpose]" => lambda do |store|
              store.create(another)
              store.create(other)
              read.call(store).nil?
            end,
            "[contract:otp-store/consume/claims-active-code-exactly-n]" => lambda do |store|
              add.call(store)
              race { claim.call(store) }.count(true) == 1
            end,
            "[contract:otp-store/consume/takes-record-out-active-set]" => lambda do |store|
              add.call(store)
              claim.call(store) && read.call(store).nil?
            end,
            "[contract:otp-store/consume/retires-every-older-active-code]" => lambda do |store|
              both.call(store)
              store.consume("two", now_ms: 2) && !claim.call(store) && read.call(store).nil?
            end,
            "[contract:otp-store/consume/leaves-code-newer-than-claimed]" => lambda do |store|
              both.call(store)
              claim.call(store) && read.call(store) == newer
            end,
            "[contract:otp-store/consume/retires-nothing-claim-fails]" => lambda do |store|
              both.call(store)
              !store.consume("absent", now_ms: 2) && read.call(store) == newer
            end,
            "[contract:otp-store/consume/store-keeping-code-per-pair]" => lambda do |store|
              both.call(store)
              !claim.call(store) && store.consume("two", now_ms: 2) && read.call(store).nil?
            end,
            "[contract:otp-store/consume/leaves-other-emails-other-purposes]" => lambda do |store|
              add.call(store)
              store.create(another)
              store.create(other)
              claim.call(store)
              store.find_active("b", "signin") == another && store.find_active("a", "verify") == other
            end,
            "[contract:otp-store/consume/no-op-unknown-id]" => lambda do |store|
              !claim.call(store)
            end,
            "[contract:otp-store/invalidatebyid/deactivates-only-named-record]" => lambda do |store|
              both.call(store)
              store.invalidate_by_id("two")
              read.call(store) == row
            end,
            "[contract:otp-store/invalidatebyid/store-keeping-code-per-pair]" => lambda do |store|
              both.call(store)
              store.invalidate_by_id("two")
              read.call(store).nil?
            end,
            "[contract:otp-store/invalidatebyid/leaves-newer-code-active]" => lambda do |store|
              both.call(store)
              store.invalidate_by_id("one")
              read.call(store) == newer
            end,
            "[contract:otp-store/invalidatebyid/no-op-unknown-id]" => lambda do |store|
              add.call(store)
              store.invalidate_by_id("missing")
              read.call(store) == row
            end,
            "[contract:otp-store/invalidate/deactivates-every-active-code-pair]" => lambda do |store|
              both.call(store)
              store.invalidate("a", "signin")
              read.call(store).nil?
            end,
            "[contract:otp-store/invalidate/leaves-other-emails-other-purposes]" => lambda do |store|
              add.call(store)
              store.create(another)
              store.create(other)
              store.invalidate("a", "signin")
              store.find_active("b", "signin") == another && store.find_active("a", "verify") == other
            end,
            "[contract:otp-store/invalidate/no-op-pair-has-no]" => lambda do |store|
              store.invalidate("a", "signin")
              read.call(store).nil?
            end,
            "[contract:otp-store/recordattempt/returns-count-after-increment]" => lambda do |store|
              add.call(store)
              attempt.call(store) == 1 && attempt.call(store) == 2
            end,
            "[contract:otp-store/recordattempt/returns-0-unknown-id]" => lambda do |store|
              attempt.call(store).zero?
            end,
            "[contract:otp-store/recordattempt/counts-each-record-separately]" => lambda do |store|
              add.call(store)
              store.create(another)
              attempt.call(store)
              store.record_attempt("three") == 1 && attempt.call(store) == 2
            end,
            "[contract:otp-store/recordattempt/gives-every-concurrent-guess-own]" => lambda do |store|
              add.call(store)
              race { attempt.call(store) }.sort == (1..8).to_a
            end,
            "[contract:otp-store/emailotpservice-over-store/leaves-no-older-code-redeemable]" => lambda do |store|
              verify_newest?(store)
            end
          }
          checks.reject! do |name, _|
            history = name.include?("returns-greatest-createdat") || name.include?("leaves-code-newer") ||
                      name.include?("deactivates-only-named")
            history == one_active_code
          end
          checked_cases(checks, &factory)
        end

        # Check the identity-user-store contract against a fresh adapter per case.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.identity_user_store { Object.new }
        def self.identity_user_store(&)
          require "udibo/oauth2/identity"
          one = { login: "alice", email: "a@example.org" }.freeze
          other = { login: "bob", email: "b@example.org" }.freeze
          credential = lambda do |value, work|
            Udibo::OAuth2::Identity::PasswordCredential.new(salt: value, digest: Secret.new(value.ljust(32, ".")),
                                                            iterations: work)
          end
          first = credential.call("old", 1)
          second = credential.call("new", 2)
          create = ->(store) { store.create(one, first).id }
          legacy = Secret.new("import")
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:identity-user-store/returns-undefined-unknown-lookup-keys]" => lambda do |store|
              store.find_by_identifier("missing").nil? && store.find_by_email("missing").nil? &&
                store.get_credential("missing").nil?
            end,
            "[contract:identity-user-store/creates-distinct-users-resolves-each]" => lambda do |store|
              a = create.call(store)
              b = store.create(other, second).id
              a != b && store.find_by_identifier("alice").id == a && store.find_by_email(other[:email]).id == b &&
                store.find_by_identifier(one[:email]).id == a && store.find_by_identifier("bob").id == b
            end,
            "[contract:identity-user-store/replaces-every-credential-field-without]" => lambda do |store|
              a = create.call(store)
              b = store.create(other, first).id
              store.set_credential(a, second)
              store.get_credential(a) == second && store.get_credential(b) == first
            end,
            "[contract:identity-user-store/compares-credential-values-including-every]" => lambda do |store|
              a = create.call(store)
              wrong = [credential.call("old", 2), credential.call("old", nil), credential.call("x", 1)]
              wrong.none? do |value|
                store.replace_credential(a, value, second)
              end && store.replace_credential(a, credential.call("old", 1), second)
            end,
            "[contract:identity-user-store/upgrades-absent-credential-only-once]" => lambda do |store|
              a = store.insert(one, nil, nil).id
              store.replace_credential(a, nil, first) && !store.replace_credential(a, nil, second)
            end,
            "[contract:identity-user-store/allows-exactly-concurrent-replacement-same]" => lambda do |store|
              a = create.call(store)
              race { store.replace_credential(a, first, second) }.count(true) == 1
            end,
            "[contract:identity-user-store/resets-credential-revokes-every-session]" => lambda do |store|
              a = create.call(store)
              b = store.create(other, first).id
              store.sessions(a, 2)
              store.sessions(b, 1)
              store.reset_credential(a, second) == 2 && store.snapshot(a)[:sessions].empty? &&
                store.snapshot(b)[:sessions].size == 1 && store.get_credential(a) == second
            end,
            "[contract:identity-user-store/changes-nothing-reset-fails-step]" => lambda do |store|
              a = create.call(store)
              store.sessions(a, 2)
              previous = store.snapshot(a)
              failed = catch(:failure) { store.reset_credential(a, second) { throw :failure, true } }
              failed == true && store.snapshot(a) == previous
            end,
            "[contract:identity-user-store/verifies-only-issued-email-idempotent]" => lambda do |store|
              a = create.call(store)
              !store.mark_email_verified(a, "other") && !store.snapshot(a)[:verified] && 2.times.all? do
                store.mark_email_verified(a, one[:email])
              end && store.snapshot(a)[:verified]
            end,
            "[contract:identity-user-store/upgrades-imported-credential-only-imported]" => lambda do |store|
              a = store.insert(one, nil, legacy).id
              !store.replace_credential(a, nil, first, legacy: Secret.new("different")) &&
                store.replace_credential(a, nil, first, legacy: Secret.new("import")) &&
                !store.replace_credential(a, nil, second, legacy: legacy)
            end,
            "[contract:identity-user-store/clears-selected-imported-credential-idempotent]" => lambda do |store|
              a = store.insert(one, nil, legacy).id
              b = store.insert(other, nil, legacy).id
              2.times { store.clear_legacy_credential(a) }
              store.get_legacy_credential(a).nil? && store.get_legacy_credential(b).matches?("import")
            end
          }
          checked_cases(checks, &)
        end

        def self.verify_newest?(store)
          user = Data.define(:id).new("one")
          # @type var accounts: untyped
          accounts = Object.new
          accounts.define_singleton_method(:find_by_email) { |_| user }
          accounts.define_singleton_method(:email_of) { |_| "a@example.org" }
          # @type var messages: Array[untyped]
          messages = []
          service = Udibo::OAuth2::Identity::MailService.new(users: accounts, otp: store, failed_sign_in_floor_ms: 0,
                                                             delivery: lambda { |item|
                                                               messages << item
                                                             })
          2.times { service.request_sign_in_code("a@example.org") }
          newest = service.verify_sign_in_code(email: "a@example.org", code: messages.fetch(1)[:code])
          previous = service.verify_sign_in_code(email: "a@example.org", code: messages.fetch(0)[:code])
          newest[:status] == "success" && previous[:status] == "invalid"
        end
        private_class_method :verify_newest?
      end
    end
  end
end
